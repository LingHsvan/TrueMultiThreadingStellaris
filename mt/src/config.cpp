#include "config.h"

#include <cstring>
#include <cwchar>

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

static void wide_to_utf8(const wchar_t* src, char* dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src || src[0] == L'\0') return;
    int written = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, static_cast<int>(dst_cap), nullptr, nullptr);
    if (written <= 0) {
        dst[0] = '\0';
    } else {
        dst[dst_cap - 1] = '\0';
    }
}

} // namespace

IniLoadResult config_apply_ini_buffer(const char* data, size_t len) {
    IniLoadResult res{};
    if (!data || len == 0) {
        return res;
    }

    const DWORD saved_gle = GetLastError();

    // Strip optional UTF-8 BOM (EF BB BF)
    size_t pos = 0;
    if (len >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        pos = 3;
    }

    HANDLE heap = GetProcessHeap();
    auto* entries = static_cast<IniEntry*>(
        HeapAlloc(heap, HEAP_ZERO_MEMORY, sizeof(IniEntry) * kMaxIniEntries));
    if (!entries) {
        SetLastError(saved_gle);
        return res;
    }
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

        // Find first '=' separator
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

        // Strictly accept only MTS_* configuration keys
        if (!key_ok || std::strncmp(norm_key, "MTS_", 4) != 0) {
            ++res.keys_ignored;
            continue;
        }

        size_t v_start = eq_pos + 1;
        size_t v_end   = line_end;
        trim_span(data, v_start, v_end);

        // Handle quoted values ("..." or '...') vs unquoted values with optional inline #/; comments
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
            // Strip unquoted inline comment starting at '#' or ';' at start of value or after whitespace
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

        // Deduplicate within this INI buffer (later lines override earlier lines in the same file)
        size_t target_idx = entry_count;
        for (size_t i = 0; i < entry_count; ++i) {
            if (std::strcmp(entries[i].key, norm_key) == 0) {
                target_idx = i;
                ++res.duplicate_keys_overridden;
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

    // Apply collected MTS_* settings with STRICT env-var-wins precedence
    for (size_t i = 0; i < entry_count; ++i) {
        const IniEntry& e = entries[i];
        if (!e.has_val) {
            ++res.keys_ignored;
            continue;
        }

        char probe[2] = {};
        SetLastError(ERROR_SUCCESS);
        const DWORD exist_len = GetEnvironmentVariableA(e.key, probe, static_cast<DWORD>(sizeof(probe)));
        const bool already_set = (exist_len > 0) || (GetLastError() != ERROR_ENVVAR_NOT_FOUND);

        if (already_set) {
            ++res.keys_skipped_env;
            const size_t cur_len = std::strlen(res.skipped_keys_sample);
            const size_t key_len = std::strlen(e.key);
            const size_t sep_len = (cur_len > 0) ? 1u : 0u;
            if (cur_len + sep_len + key_len + 1u < sizeof(res.skipped_keys_sample)) {
                if (sep_len > 0) {
                    res.skipped_keys_sample[cur_len] = ',';
                }
                std::memcpy(res.skipped_keys_sample + cur_len + sep_len, e.key, key_len + 1u);
            }
        } else {
            if (SetEnvironmentVariableA(e.key, e.val)) {
                ++res.keys_loaded;
            }
        }
    }

    HeapFree(heap, 0, entries);
    SetLastError(saved_gle);
    return res;
}

IniLoadResult config_load_ini_file(const wchar_t* ini_path) {
    IniLoadResult res{};
    if (!ini_path || ini_path[0] == L'\0') {
        return res;
    }

    const DWORD saved_gle = GetLastError();
    wide_to_utf8(ini_path, res.ini_path_utf8, sizeof(res.ini_path_utf8));

    HANDLE h = CreateFileW(
        ini_path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        SetLastError(saved_gle);
        return res;
    }

    res.found = true;

    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(h, &file_size) || file_size.QuadPart <= 0) {
        CloseHandle(h);
        SetLastError(saved_gle);
        return res;
    }

    const size_t to_read = (static_cast<uint64_t>(file_size.QuadPart) > kMaxIniFileBytes)
                               ? kMaxIniFileBytes
                               : static_cast<size_t>(file_size.QuadPart);

    HANDLE heap = GetProcessHeap();
    auto* buf = static_cast<char*>(HeapAlloc(heap, 0, to_read + 1));
    if (!buf) {
        CloseHandle(h);
        SetLastError(saved_gle);
        return res;
    }

    size_t total_read = 0;
    while (total_read < to_read) {
        DWORD chunk = 0;
        const DWORD req = static_cast<DWORD>(to_read - total_read);
        if (!ReadFile(h, buf + total_read, req, &chunk, nullptr) || chunk == 0) {
            break;
        }
        total_read += static_cast<size_t>(chunk);
    }
    buf[total_read] = '\0';
    CloseHandle(h);

    IniLoadResult parsed = config_apply_ini_buffer(buf, total_read);
    HeapFree(heap, 0, buf);

    res.keys_loaded               = parsed.keys_loaded;
    res.keys_skipped_env          = parsed.keys_skipped_env;
    res.keys_ignored              = parsed.keys_ignored;
    res.duplicate_keys_overridden = parsed.duplicate_keys_overridden;
    res.lines_parsed              = parsed.lines_parsed;
    std::memcpy(res.skipped_keys_sample, parsed.skipped_keys_sample, sizeof(res.skipped_keys_sample));

    SetLastError(saved_gle);
    return res;
}

IniLoadResult config_load_ini_for_module(HMODULE dll_mod) {
    IniLoadResult res{};
    const DWORD saved_gle = GetLastError();

    constexpr DWORD kPathCap = 1024;
    wchar_t path[kPathCap] = {};
    const DWORD len = GetModuleFileNameW(dll_mod, path, kPathCap);
    if (len == 0 || len >= kPathCap) {
        SetLastError(saved_gle);
        return res;
    }

    wchar_t* slash  = std::wcsrchr(path, L'\\');
    wchar_t* fslash = std::wcsrchr(path, L'/');
    if (fslash && (!slash || fslash > slash)) {
        slash = fslash;
    }

    constexpr const wchar_t kIniName[] = L"stellaris_mt.ini";
    constexpr size_t kIniNameLen = (sizeof(kIniName) / sizeof(kIniName[0])) - 1;

    wchar_t* dst = slash ? (slash + 1) : path;
    const size_t prefix_len = static_cast<size_t>(dst - path);
    if (prefix_len + kIniNameLen + 1 >= kPathCap) {
        SetLastError(saved_gle);
        return res;
    }
    std::wmemcpy(dst, kIniName, kIniNameLen + 1);

    res = config_load_ini_file(path);
    SetLastError(saved_gle);
    return res;
}

} // namespace mts
