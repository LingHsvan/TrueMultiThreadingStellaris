#include "config.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace mts {

namespace {

constexpr size_t kMaxIniFileBytes = 256u * 1024u;
constexpr size_t kMaxIniEntries   = 256u;
constexpr size_t kMaxKeyLen       = 96u;
constexpr size_t kMaxValLen       = 384u;

struct IniEntry {
    char key[kMaxKeyLen] = {};
    char val[kMaxValLen] = {};
    bool has_val         = false;
};

static inline bool is_ascii_space(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static inline bool is_valid_key_char(char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_';
}

static inline char to_upper_ascii(char c) {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
}

static void trim_span(const char* base, size_t& start, size_t& end) {
    while (start < end && is_ascii_space(base[start])) {
        ++start;
    }
    while (end > start && is_ascii_space(base[end - 1])) {
        --end;
    }
}

} // namespace

IniLoadResult config_apply_ini_buffer(const char* data, size_t len) {
    IniLoadResult res{};
    if (!data || len == 0) {
        return res;
    }

    // Strip optional UTF-8 BOM (EF BB BF)
    size_t pos = 0;
    if (len >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        pos = 3;
    }

    std::vector<IniEntry> entries(kMaxIniEntries);
    size_t entry_count = 0;

    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && data[pos] != '\n') {
            ++pos;
        }
        size_t line_end = pos;
        if (pos < len && data[pos] == '\n') {
            ++pos;
        }
        ++res.lines_parsed;

        trim_span(data, line_start, line_end);
        if (line_start >= line_end) {
            continue;
        }

        const char first = data[line_start];
        if (first == '#' || first == ';' || first == '[') {
            continue;
        }

        size_t eq_pos = line_end;
        for (size_t i = line_start; i < line_end; ++i) {
            if (data[i] == '=') {
                eq_pos = i;
                break;
            }
        }
        if (eq_pos == line_end) {
            ++res.keys_ignored;
            continue;
        }

        size_t k_start = line_start;
        size_t k_end   = eq_pos;
        trim_span(data, k_start, k_end);

        const size_t k_len = k_end - k_start;
        if (k_len < 5 || k_len >= kMaxKeyLen) {
            ++res.keys_ignored;
            continue;
        }

        char norm_key[kMaxKeyLen] = {};
        bool key_ok = true;
        for (size_t i = 0; i < k_len; ++i) {
            char c = data[k_start + i];
            if (!is_valid_key_char(c)) {
                key_ok = false;
                break;
            }
            norm_key[i] = to_upper_ascii(c);
        }
        norm_key[k_len] = '\0';

        if (!key_ok || std::strncmp(norm_key, "MTS_", 4) != 0) {
            ++res.keys_ignored;
            continue;
        }

        size_t v_start = eq_pos + 1;
        size_t v_end   = line_end;
        trim_span(data, v_start, v_end);

        if (v_start < v_end && (data[v_start] == '"' || data[v_start] == '\'')) {
            const char quote = data[v_start];
            size_t close_pos = v_end;
            for (size_t i = v_start + 1; i < v_end; ++i) {
                if (data[i] == quote) {
                    close_pos = i;
                    break;
                }
            }
            if (close_pos < v_end) {
                v_start = v_start + 1;
                v_end   = close_pos;
            }
        } else {
            for (size_t i = v_start; i < v_end; ++i) {
                if (data[i] == '#' || data[i] == ';') {
                    if (i == v_start || data[i - 1] == ' ' || data[i - 1] == '\t') {
                        v_end = i;
                        break;
                    }
                }
            }
            trim_span(data, v_start, v_end);
        }

        const size_t v_len = v_end - v_start;
        if (v_len >= kMaxValLen) {
            ++res.keys_ignored;
            continue;
        }

        size_t target_idx = entry_count;
        for (size_t i = 0; i < entry_count; ++i) {
            if (std::strcmp(entries[i].key, norm_key) == 0) {
                target_idx = i;
                break;
            }
        }
        if (target_idx == entry_count) {
            if (entry_count >= kMaxIniEntries) {
                ++res.keys_ignored;
                continue;
            }
            ++entry_count;
            std::memcpy(entries[target_idx].key, norm_key, k_len + 1);
        }

        if (v_len > 0) {
            std::memcpy(entries[target_idx].val, data + v_start, v_len);
            entries[target_idx].val[v_len] = '\0';
            entries[target_idx].has_val    = true;
        } else {
            entries[target_idx].val[0]  = '\0';
            entries[target_idx].has_val = false;
        }
    }

    for (size_t i = 0; i < entry_count; ++i) {
        const IniEntry& e = entries[i];
        if (!e.has_val) {
            ++res.keys_ignored;
            continue;
        }
        if (std::getenv(e.key) != nullptr) {
            ++res.keys_skipped_env;
        } else {
            if (::setenv(e.key, e.val, 0) == 0) {
                ++res.keys_loaded;
            }
        }
    }

    return res;
}

IniLoadResult config_load_ini_file(const char* ini_path) {
    IniLoadResult res{};
    if (!ini_path || ini_path[0] == '\0') {
        return res;
    }

    std::snprintf(res.ini_path_utf8, sizeof(res.ini_path_utf8), "%s", ini_path);

    int fd = ::open(ini_path, O_RDONLY);
    if (fd < 0) {
        return res;
    }

    res.found = true;

    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size <= 0) {
        ::close(fd);
        return res;
    }

    const size_t to_read = (static_cast<uint64_t>(st.st_size) > kMaxIniFileBytes)
                               ? kMaxIniFileBytes
                               : static_cast<size_t>(st.st_size);

    std::vector<char> buf(to_read + 1u, '\0');
    size_t total_read = 0;
    while (total_read < to_read) {
        ssize_t n = ::read(fd, buf.data() + total_read, to_read - total_read);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total_read += static_cast<size_t>(n);
    }
    ::close(fd);
    buf[total_read] = '\0';

    IniLoadResult parsed = config_apply_ini_buffer(buf.data(), total_read);
    res.keys_loaded      = parsed.keys_loaded;
    res.keys_skipped_env = parsed.keys_skipped_env;
    res.keys_ignored     = parsed.keys_ignored;
    res.lines_parsed     = parsed.lines_parsed;
    return res;
}

IniLoadResult config_load_ini_file(const wchar_t* ini_path) {
    if (!ini_path || ini_path[0] == L'\0') {
        return IniLoadResult{};
    }
    char utf8[780] = {};
    size_t i = 0;
    while (ini_path[i] != L'\0' && i + 1 < sizeof(utf8)) {
        if (ini_path[i] < 0 || ini_path[i] > 0x7F) return IniLoadResult{};
        utf8[i] = static_cast<char>(ini_path[i]);
        ++i;
    }
    utf8[i] = '\0';
    return config_load_ini_file(utf8);
}

IniLoadResult config_load_ini_for_module(MtsModuleHandle /*dll_mod*/) {
    Dl_info dli{};
    if (::dladdr(reinterpret_cast<const void*>(&config_load_ini_for_module), &dli) == 0 || !dli.dli_fname) {
        return IniLoadResult{};
    }

    char path[780] = {};
    std::snprintf(path, sizeof(path), "%s", dli.dli_fname);
    char* slash = std::strrchr(path, '/');
    if (!slash) {
        return config_load_ini_file("stellaris_mt.ini");
    }

    constexpr const char kIniName[] = "stellaris_mt.ini";
    const size_t prefix_len = static_cast<size_t>((slash + 1) - path);
    if (prefix_len + sizeof(kIniName) >= sizeof(path)) {
        return IniLoadResult{};
    }
    std::memcpy(slash + 1, kIniName, sizeof(kIniName));
    return config_load_ini_file(path);
}

} // namespace mts
