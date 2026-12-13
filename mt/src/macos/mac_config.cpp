#include "mac_config.h"
#include "mac_topology.h"

#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#if defined(__APPLE__)
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mts::mac {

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

static inline bool is_ascii_space(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static inline bool is_valid_key_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_';
}

static inline char to_upper_ascii(char c) noexcept {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
}

static void trim_span(const char* base, size_t& start, size_t& end) noexcept {
    while (start < end && is_ascii_space(base[start])) {
        ++start;
    }
    while (end > start && is_ascii_space(base[end - 1])) {
        --end;
    }
}

static bool ascii_ieq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (to_upper_ascii(*a) != to_upper_ascii(*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

#if defined(__APPLE__)
pthread_mutex_t   g_log_mutex       = PTHREAD_MUTEX_INITIALIZER;
#endif
std::atomic<bool> g_log_enabled{false};
int               g_log_fd          = -1;
bool              g_log_owns_fd     = false;
uint64_t          g_log_boot_cntvct = 0;
uint64_t          g_log_cntfrq_hz   = 0;

} // namespace

bool mac_env_bool(const char* name, bool default_val) {
    if (!name || name[0] == '\0') return default_val;
    const char* raw = std::getenv(name);
    if (!raw || raw[0] == '\0') return default_val;

    size_t s = 0;
    size_t e = std::strlen(raw);
    trim_span(raw, s, e);
    const size_t len = e - s;
    if (len == 0 || len >= 32u) return default_val;

    char token[32] = {};
    std::memcpy(token, raw + s, len);
    token[len] = '\0';

    if (ascii_ieq(token, "1") || ascii_ieq(token, "true") || ascii_ieq(token, "yes") ||
        ascii_ieq(token, "on") || ascii_ieq(token, "y") || ascii_ieq(token, "t")) {
        return true;
    }
    if (ascii_ieq(token, "0") || ascii_ieq(token, "false") || ascii_ieq(token, "no") ||
        ascii_ieq(token, "off") || ascii_ieq(token, "n") || ascii_ieq(token, "f")) {
        return false;
    }
    return default_val;
}

int mac_env_int(const char* name, int default_val) {
    if (!name || name[0] == '\0') return default_val;
    const char* raw = std::getenv(name);
    if (!raw || raw[0] == '\0') return default_val;

    while (is_ascii_space(*raw)) {
        ++raw;
    }
    if (*raw == '\0') return default_val;

    errno = 0;
    char* end = nullptr;
    const long parsed = std::strtol(raw, &end, 10);
    if (end == raw || errno == ERANGE || parsed < INT_MIN || parsed > INT_MAX) {
        return default_val;
    }
    while (*end != '\0' && is_ascii_space(*end)) {
        ++end;
    }
    if (*end != '\0') {
        return default_val;
    }
    return static_cast<int>(parsed);
}

MacIniLoadResult mac_config_apply_ini_buffer(const char* data, size_t len) noexcept {
    MacIniLoadResult res{};
    if (!data || len == 0) {
        return res;
    }

    size_t pos = 0;
    if (len >= 3 &&
        static_cast<unsigned char>(data[0]) == 0xEF &&
        static_cast<unsigned char>(data[1]) == 0xBB &&
        static_cast<unsigned char>(data[2]) == 0xBF) {
        pos = 3;
    }

    auto* entries = static_cast<IniEntry*>(std::calloc(kMaxIniEntries, sizeof(IniEntry)));
    if (!entries) {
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
            const char c = data[k_start + i];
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

    // Apply collected MTS_* settings with STRICT environment-variable-wins precedence (`setenv(..., 0)`).
    for (size_t i = 0; i < entry_count; ++i) {
        const IniEntry& e = entries[i];
        if (!e.has_val) {
            ++res.keys_ignored;
            continue;
        }
#if defined(__APPLE__)
        if (std::getenv(e.key) != nullptr) {
            ++res.keys_skipped_env;
        } else if (::setenv(e.key, e.val, 0) == 0) {
            ++res.keys_loaded;
        }
#endif
    }

    std::free(entries);
    return res;
}

MacIniLoadResult mac_config_load_ini_file(const char* ini_path) noexcept {
    MacIniLoadResult res{};
    if (!ini_path || ini_path[0] == '\0') {
        return res;
    }
    std::snprintf(res.ini_path, sizeof(res.ini_path), "%s", ini_path);

#if defined(__APPLE__)
    const int fd = ::open(ini_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return res;
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return res;
    }

    res.found = true;
    if (st.st_size <= 0) {
        ::close(fd);
        return res;
    }

    const size_t to_read = (static_cast<uint64_t>(st.st_size) > kMaxIniFileBytes)
                               ? kMaxIniFileBytes
                               : static_cast<size_t>(st.st_size);
    char* buf = static_cast<char*>(std::malloc(to_read + 1));
    if (!buf) {
        ::close(fd);
        return res;
    }

    size_t total = 0;
    while (total < to_read) {
        const ssize_t n = ::read(fd, buf + total, to_read - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total += static_cast<size_t>(n);
    }
    buf[total] = '\0';
    ::close(fd);

    const MacIniLoadResult parsed = mac_config_apply_ini_buffer(buf, total);
    std::free(buf);

    res.keys_loaded      = parsed.keys_loaded;
    res.keys_skipped_env = parsed.keys_skipped_env;
    res.keys_ignored     = parsed.keys_ignored;
    res.lines_parsed     = parsed.lines_parsed;
#endif

    return res;
}

MacIniLoadResult mac_config_load_default_ini(const void* symbol_in_dylib) noexcept {
    const char* custom_path = std::getenv("MTS_CONFIG_PATH");
    if (custom_path && custom_path[0] != '\0') {
        return mac_config_load_ini_file(custom_path);
    }

#if defined(__APPLE__)
    const void* sym = symbol_in_dylib ? symbol_in_dylib : reinterpret_cast<const void*>(&mac_config_load_default_ini);
    Dl_info info{};
    if (::dladdr(sym, &info) != 0 && info.dli_fname && info.dli_fname[0] != '\0') {
        const char* slash = std::strrchr(info.dli_fname, '/');
        char candidate[1024] = {};
        if (slash) {
            const size_t dir_len = static_cast<size_t>(slash - info.dli_fname);
            if (dir_len + sizeof("/stellaris_mt.ini") < sizeof(candidate)) {
                std::memcpy(candidate, info.dli_fname, dir_len);
                std::snprintf(candidate + dir_len, sizeof(candidate) - dir_len, "/stellaris_mt.ini");
                return mac_config_load_ini_file(candidate);
            }
        } else {
            return mac_config_load_ini_file("stellaris_mt.ini");
        }
    }
#else
    (void)symbol_in_dylib;
#endif
    return MacIniLoadResult{};
}

void mac_log_init() noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_log_mutex);

    if (g_log_owns_fd && g_log_fd >= 0) {
        ::close(g_log_fd);
    }
    g_log_fd      = -1;
    g_log_owns_fd = false;
    g_log_enabled.store(false, std::memory_order_release);

    const char* raw = std::getenv("MTS_MT_LOG");
    if (!raw || raw[0] == '\0') {
        pthread_mutex_unlock(&g_log_mutex);
        return;
    }

    size_t s = 0;
    size_t e = std::strlen(raw);
    trim_span(raw, s, e);
    if (e <= s) {
        pthread_mutex_unlock(&g_log_mutex);
        return;
    }

    char spec[1024] = {};
    const size_t spec_len = (e - s < sizeof(spec) - 1) ? (e - s) : (sizeof(spec) - 1);
    std::memcpy(spec, raw + s, spec_len);
    spec[spec_len] = '\0';

    if (ascii_ieq(spec, "0") || ascii_ieq(spec, "false") ||
        ascii_ieq(spec, "off") || ascii_ieq(spec, "no")) {
        pthread_mutex_unlock(&g_log_mutex);
        return;
    }

    if (g_log_boot_cntvct == 0) {
        g_log_boot_cntvct = mac_read_cntvct();
        g_log_cntfrq_hz   = mac_read_cntfrq_hz();
    }

    if (ascii_ieq(spec, "stdout")) {
        g_log_fd      = STDOUT_FILENO;
        g_log_owns_fd = false;
    } else if (ascii_ieq(spec, "1") || ascii_ieq(spec, "true") ||
               ascii_ieq(spec, "yes") || ascii_ieq(spec, "on") ||
               ascii_ieq(spec, "stderr")) {
        const char* alt_file = std::getenv("MTS_LOG_PATH");
        if (alt_file && alt_file[0] != '\0') {
            const int fd = ::open(alt_file, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0644);
            if (fd >= 0) {
                g_log_fd      = fd;
                g_log_owns_fd = true;
            } else {
                g_log_fd      = STDERR_FILENO;
                g_log_owns_fd = false;
            }
        } else {
            g_log_fd      = STDERR_FILENO;
            g_log_owns_fd = false;
        }
    } else {
        const int fd = ::open(spec, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) {
            g_log_fd      = fd;
            g_log_owns_fd = true;
        } else {
            g_log_fd      = STDERR_FILENO;
            g_log_owns_fd = false;
        }
    }

    g_log_enabled.store(g_log_fd >= 0, std::memory_order_release);
    pthread_mutex_unlock(&g_log_mutex);
#endif
}

void mac_log_shutdown() noexcept {
#if defined(__APPLE__)
    pthread_mutex_lock(&g_log_mutex);
    g_log_enabled.store(false, std::memory_order_release);
    if (g_log_owns_fd && g_log_fd >= 0) {
        ::close(g_log_fd);
    }
    g_log_fd      = -1;
    g_log_owns_fd = false;
    pthread_mutex_unlock(&g_log_mutex);
#endif
}

bool mac_log_is_enabled() noexcept {
    return g_log_enabled.load(std::memory_order_acquire);
}

void mac_log(const char* fmt, ...) {
#if defined(__APPLE__)
    if (!g_log_enabled.load(std::memory_order_acquire) || !fmt) {
        return;
    }

    const uint64_t now_ticks = mac_read_cntvct();
    uint64_t tid = 0;
    ::pthread_threadid_np(nullptr, &tid);

    char msg[1024] = {};
    va_list ap;
    va_start(ap, fmt);
    int msg_len = std::vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (msg_len < 0) return;
    if (static_cast<size_t>(msg_len) >= sizeof(msg)) {
        msg_len = static_cast<int>(sizeof(msg) - 1);
    }
    while (msg_len > 0 && (msg[msg_len - 1] == '\n' || msg[msg_len - 1] == '\r')) {
        msg[--msg_len] = '\0';
    }

    pthread_mutex_lock(&g_log_mutex);
    if (g_log_fd >= 0) {
        const uint64_t delta_ticks = (now_ticks >= g_log_boot_cntvct) ? (now_ticks - g_log_boot_cntvct) : 0ULL;
        const uint64_t elapsed_us  = mac_ticks_to_us(delta_ticks, g_log_cntfrq_hz);
        const unsigned long long ms_whole = static_cast<unsigned long long>(elapsed_us / 1000ULL);
        const unsigned long long ms_frac  = static_cast<unsigned long long>(elapsed_us % 1000ULL);

        char line[1200] = {};
        int line_len = std::snprintf(
            line,
            sizeof(line),
            "[stellaris_mt %6llu.%03llums tid=%llu] %s\n",
            ms_whole,
            ms_frac,
            static_cast<unsigned long long>(tid),
            msg);
        if (line_len > 0) {
            const size_t to_write = (static_cast<size_t>(line_len) < sizeof(line))
                                        ? static_cast<size_t>(line_len)
                                        : (sizeof(line) - 1u);
            const ssize_t unused_rc = ::write(g_log_fd, line, to_write);
            (void)unused_rc;
        }
    }
    pthread_mutex_unlock(&g_log_mutex);
#else
    (void)fmt;
#endif
}

void mac_format_uuid(const uint8_t uuid[16], char out_buf[37]) noexcept {
    if (!out_buf) return;
    if (!uuid) {
        out_buf[0] = '\0';
        return;
    }
    std::snprintf(
        out_buf,
        37,
        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        uuid[0], uuid[1], uuid[2], uuid[3],
        uuid[4], uuid[5],
        uuid[6], uuid[7],
        uuid[8], uuid[9],
        uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
}

} // namespace mts::mac
