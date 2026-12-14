// Self-contained Mach-O LC_LOAD_WEAK_DYLIB injector for macOS ARM64 binaries
// (supports both Universal FAT and thin MH_MAGIC_64 arm64 executables).

#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint32_t align8(uint32_t v) {
    return (v + 7u) & ~7u;
}

static int inject_slice(int fd, uint64_t slice_offset, uint64_t slice_size, const char* dylib_path) {
    if (slice_size < sizeof(struct mach_header_64)) {
        fprintf(stderr, "insert_dylib_weak: slice too small\n");
        return 1;
    }

    struct mach_header_64 mh;
    if (pread(fd, &mh, sizeof(mh), (off_t)slice_offset) != (ssize_t)sizeof(mh)) {
        perror("pread mach_header_64");
        return 1;
    }

    if (mh.magic != MH_MAGIC_64) {
        fprintf(stderr, "insert_dylib_weak: expected MH_MAGIC_64, got 0x%08x\n", mh.magic);
        return 1;
    }
    if (mh.cputype != CPU_TYPE_ARM64) {
        fprintf(stderr, "insert_dylib_weak: expected CPU_TYPE_ARM64, got 0x%x\n", mh.cputype);
        return 1;
    }
    if ((mh.cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) {
        fprintf(stderr, "insert_dylib_weak: refusing arm64e slice\n");
        return 1;
    }

    if (sizeof(struct mach_header_64) + (uint64_t)mh.sizeofcmds > slice_size) {
        fprintf(stderr, "insert_dylib_weak: sizeofcmds exceeds slice size\n");
        return 1;
    }

    uint8_t* cmds = (uint8_t*)malloc(mh.sizeofcmds);
    if (!cmds) {
        fprintf(stderr, "insert_dylib_weak: out of memory\n");
        return 1;
    }
    if (pread(fd, cmds, mh.sizeofcmds, (off_t)(slice_offset + sizeof(struct mach_header_64))) != (ssize_t)mh.sizeofcmds) {
        perror("pread load commands");
        free(cmds);
        return 1;
    }

    uint64_t min_sect_off = UINT64_MAX;
    int has_code_signature = 0;
    uint32_t pos = 0;
    for (uint32_t i = 0; i < mh.ncmds; ++i) {
        if (sizeof(struct load_command) > mh.sizeofcmds - pos) {
            fprintf(stderr, "insert_dylib_weak: truncated load command %u\n", i);
            free(cmds);
            return 1;
        }
        const struct load_command* lc = (const struct load_command*)(cmds + pos);
        if (lc->cmdsize < sizeof(struct load_command) || lc->cmdsize > mh.sizeofcmds - pos) {
            fprintf(stderr, "insert_dylib_weak: invalid load command %u size %u\n", i, lc->cmdsize);
            free(cmds);
            return 1;
        }

        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB) {
            if (lc->cmdsize >= sizeof(struct dylib_command)) {
                const struct dylib_command* dc = (const struct dylib_command*)lc;
                uint32_t name_off = dc->dylib.name.offset;
                if (name_off < lc->cmdsize) {
                    const char* existing = (const char*)(cmds + pos + name_off);
                    size_t max_len = lc->cmdsize - name_off;
                    if (strnlen(existing, max_len) < max_len && strcmp(existing, dylib_path) == 0) {
                        printf("insert_dylib_weak: '%s' already present (idempotent ok)\n", dylib_path);
                        free(cmds);
                        return 0;
                    }
                }
            }
        } else if (lc->cmd == LC_SEGMENT_64) {
            if (lc->cmdsize < sizeof(struct segment_command_64)) {
                fprintf(stderr, "insert_dylib_weak: truncated LC_SEGMENT_64 command %u\n", i);
                free(cmds);
                return 1;
            }
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            if ((uint64_t)seg->nsects * sizeof(struct section_64) >
                (uint64_t)(lc->cmdsize - sizeof(struct segment_command_64))) {
                fprintf(stderr, "insert_dylib_weak: LC_SEGMENT_64 nsects (%u) exceeds cmdsize (%u)\n",
                        seg->nsects, lc->cmdsize);
                free(cmds);
                return 1;
            }
            if (strncmp(seg->segname, SEG_TEXT, 16) == 0) {
                const struct section_64* sects = (const struct section_64*)(cmds + pos + sizeof(struct segment_command_64));
                for (uint32_t s = 0; s < seg->nsects; ++s) {
                    if (sects[s].offset != 0 && (uint64_t)sects[s].offset < min_sect_off) {
                        min_sect_off = (uint64_t)sects[s].offset;
                    }
                }
            }
        } else if (lc->cmd == LC_CODE_SIGNATURE) {
            has_code_signature = 1;
        }
        pos += lc->cmdsize;
    }

    const uint32_t path_len = (uint32_t)strlen(dylib_path) + 1u;
    const uint32_t new_cmdsize = align8((uint32_t)sizeof(struct dylib_command) + path_len);
    const uint64_t end_of_cmds = sizeof(struct mach_header_64) + (uint64_t)mh.sizeofcmds;

    if (min_sect_off == UINT64_MAX || end_of_cmds + new_cmdsize > min_sect_off) {
        fprintf(stderr,
                "insert_dylib_weak: insufficient header padding (end=%llu need=%u min_sect_off=%llu)\n",
                (unsigned long long)end_of_cmds, new_cmdsize, (unsigned long long)min_sect_off);
        free(cmds);
        return 1;
    }

    uint8_t* slack = (uint8_t*)malloc(new_cmdsize);
    if (!slack) {
        free(cmds);
        return 1;
    }
    if (pread(fd, slack, new_cmdsize, (off_t)(slice_offset + end_of_cmds)) != (ssize_t)new_cmdsize) {
        perror("pread header slack");
        free(slack);
        free(cmds);
        return 1;
    }
    for (uint32_t i = 0; i < new_cmdsize; ++i) {
        if (slack[i] != 0) {
            fprintf(stderr, "insert_dylib_weak: header slack at +%u is non-zero (0x%02x)\n", i, slack[i]);
            free(slack);
            free(cmds);
            return 1;
        }
    }

    memset(slack, 0, new_cmdsize);
    struct dylib_command* dc = (struct dylib_command*)slack;
    dc->cmd = LC_LOAD_WEAK_DYLIB;
    dc->cmdsize = new_cmdsize;
    dc->dylib.name.offset = (uint32_t)sizeof(struct dylib_command);
    dc->dylib.timestamp = 2;
    dc->dylib.current_version = 0x00010000u;
    dc->dylib.compatibility_version = 0x00010000u;
    memcpy(slack + sizeof(struct dylib_command), dylib_path, path_len);

    if (pwrite(fd, slack, new_cmdsize, (off_t)(slice_offset + end_of_cmds)) != (ssize_t)new_cmdsize) {
        perror("pwrite dylib_command");
        free(slack);
        free(cmds);
        return 1;
    }

    mh.ncmds += 1u;
    mh.sizeofcmds += new_cmdsize;
    if (pwrite(fd, &mh, sizeof(mh), (off_t)slice_offset) != (ssize_t)sizeof(mh)) {
        perror("pwrite mach_header_64");
        free(slack);
        free(cmds);
        return 1;
    }

    free(slack);
    free(cmds);
    printf("insert_dylib_weak: injected LC_LOAD_WEAK_DYLIB '%s' (%u bytes, ncmds=%u, sizeofcmds=%u)\n",
           dylib_path, new_cmdsize, mh.ncmds, mh.sizeofcmds);
    if (has_code_signature) {
        printf("insert_dylib_weak: note: LC_CODE_SIGNATURE is present; ad-hoc re-signing is required "
               "(codesign --force --sign - <binary>, without --options runtime)\n");
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <dylib_install_path> <macho_binary>\n", argv[0]);
        return 2;
    }

    const char* dylib_path = argv[1];
    const char* bin_path = argv[2];

    int fd = open(bin_path, O_RDWR);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        perror("fstat");
        close(fd);
        return 1;
    }
    uint64_t file_size = (uint64_t)st.st_size;

    uint32_t magic = 0;
    if (pread(fd, &magic, sizeof(magic), 0) != (ssize_t)sizeof(magic)) {
        perror("pread magic");
        close(fd);
        return 1;
    }

    int rc = 1;
    if (magic == MH_MAGIC_64) {
        rc = inject_slice(fd, 0, file_size, dylib_path);
    } else if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        struct fat_header fh;
        if (pread(fd, &fh, sizeof(fh), 0) != (ssize_t)sizeof(fh)) {
            perror("pread fat_header");
            close(fd);
            return 1;
        }
        uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
        int found = 0;
        for (uint32_t i = 0; i < nfat; ++i) {
            struct fat_arch fa;
            if (pread(fd, &fa, sizeof(fa), (off_t)(sizeof(fh) + i * sizeof(fa))) != (ssize_t)sizeof(fa)) {
                perror("pread fat_arch");
                close(fd);
                return 1;
            }
            cpu_type_t cputype = (cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa.cputype);
            if (cputype == CPU_TYPE_ARM64) {
                uint64_t off = (uint64_t)OSSwapBigToHostInt32(fa.offset);
                uint64_t sz = (uint64_t)OSSwapBigToHostInt32(fa.size);
                if (off > file_size || sz > file_size - off) {
                    fprintf(stderr, "insert_dylib_weak: arm64 FAT slice out of bounds (off=%llu sz=%llu file=%llu)\n",
                            (unsigned long long)off, (unsigned long long)sz, (unsigned long long)file_size);
                    close(fd);
                    return 1;
                }
                rc = inject_slice(fd, off, sz, dylib_path);
                found = 1;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "insert_dylib_weak: no arm64 slice in FAT binary\n");
        }
    } else if (magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        struct fat_header fh;
        if (pread(fd, &fh, sizeof(fh), 0) != (ssize_t)sizeof(fh)) {
            perror("pread fat_header64");
            close(fd);
            return 1;
        }
        uint32_t nfat = OSSwapBigToHostInt32(fh.nfat_arch);
        int found = 0;
        for (uint32_t i = 0; i < nfat; ++i) {
            struct fat_arch_64 fa;
            if (pread(fd, &fa, sizeof(fa), (off_t)(sizeof(fh) + i * sizeof(fa))) != (ssize_t)sizeof(fa)) {
                perror("pread fat_arch_64");
                close(fd);
                return 1;
            }
            cpu_type_t cputype = (cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa.cputype);
            if (cputype == CPU_TYPE_ARM64) {
                uint64_t off = OSSwapBigToHostInt64(fa.offset);
                uint64_t sz = OSSwapBigToHostInt64(fa.size);
                if (off > file_size || sz > file_size - off) {
                    fprintf(stderr, "insert_dylib_weak: arm64 FAT64 slice out of bounds (off=%llu sz=%llu file=%llu)\n",
                            (unsigned long long)off, (unsigned long long)sz, (unsigned long long)file_size);
                    close(fd);
                    return 1;
                }
                rc = inject_slice(fd, off, sz, dylib_path);
                found = 1;
                break;
            }
        }
        if (!found) {
            fprintf(stderr, "insert_dylib_weak: no arm64 slice in FAT64 binary\n");
        }
    } else {
        fprintf(stderr, "insert_dylib_weak: unsupported magic 0x%08x\n", magic);
    }

    close(fd);
    return rc;
}
