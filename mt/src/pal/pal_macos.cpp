#include "mt_module.h"
#include "pal/pal_env.h"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>

namespace mts {

namespace {

static bool narrow_wide_ascii(const wchar_t* src, char* dst, size_t dst_cap) noexcept {
    if (!src || !dst || dst_cap == 0) return false;
    size_t i = 0;
    while (src[i] != L'\0') {
        if (i + 1 >= dst_cap) return false;
        const wchar_t ch = src[i];
        if (ch < 0 || ch > 0x7F) return false;
        dst[i] = static_cast<char>(ch);
        ++i;
    }
    dst[i] = '\0';
    return true;
}

static bool parse_bool_str(const char* val, bool default_val) noexcept {
    if (!val || val[0] == '\0') return default_val;
    if (val[0] == '1' || val[0] == 'y' || val[0] == 'Y' || val[0] == 't' || val[0] == 'T') {
        return true;
    }
    if (val[0] == '0' || val[0] == 'n' || val[0] == 'N' || val[0] == 'f' || val[0] == 'F') {
        return false;
    }
    if ((val[0] == 'o' || val[0] == 'O') &&
        (val[1] == 'n' || val[1] == 'N') &&
        val[2] == '\0') {
        return true;
    }
    if ((val[0] == 'o' || val[0] == 'O') &&
        (val[1] == 'f' || val[1] == 'F') &&
        (val[2] == 'f' || val[2] == 'F') &&
        val[3] == '\0') {
        return false;
    }
    return default_val;
}

static int parse_int_str(const char* val, int default_val) noexcept {
    if (!val || val[0] == '\0') return default_val;
    char* end = nullptr;
    long parsed = std::strtol(val, &end, 10);
    if (end == val) return default_val;
    return static_cast<int>(parsed);
}

static std::atomic<MidTickPreGateFn> g_midtick_pregate_fn{nullptr};

} // namespace

bool mts_env_get(const char* name, char* out, size_t out_cap) noexcept {
    if (out && out_cap > 0) out[0] = '\0';
    if (!name || name[0] == '\0') return false;
    const char* v = std::getenv(name);
    if (!v) return false;
    if (out && out_cap > 0) {
        std::snprintf(out, out_cap, "%s", v);
    }
    return true;
}

bool mts_env_set(const char* name, const char* value, bool overwrite) noexcept {
    if (!name || name[0] == '\0' || !value) return false;
    return ::setenv(name, value, overwrite ? 1 : 0) == 0;
}

bool mts_env_unset(const char* name) noexcept {
    if (!name || name[0] == '\0') return false;
    return ::unsetenv(name) == 0;
}

bool mts_env_bool(const char* name, bool default_val) {
    if (!name || name[0] == '\0') return default_val;
    return parse_bool_str(std::getenv(name), default_val);
}

int mts_env_int(const char* name, int default_val) {
    if (!name || name[0] == '\0') return default_val;
    return parse_int_str(std::getenv(name), default_val);
}

bool mts_env_bool(const wchar_t* name, bool default_val) {
    char buf[128] = {};
    if (!narrow_wide_ascii(name, buf, sizeof(buf))) return default_val;
    return mts_env_bool(buf, default_val);
}

int mts_env_int(const wchar_t* name, int default_val) {
    char buf[128] = {};
    if (!narrow_wide_ascii(name, buf, sizeof(buf))) return default_val;
    return mts_env_int(buf, default_val);
}

void mts_json_appendf(char* buf, size_t buf_cap, size_t* pos, const char* fmt, ...) {
    if (!buf || !pos || *pos + 1 >= buf_cap) return;
    va_list ap;
    va_start(ap, fmt);
    int n = std::vsnprintf(buf + *pos, buf_cap - *pos, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t adv = static_cast<size_t>(n);
        if (*pos + adv >= buf_cap) {
            *pos = buf_cap - 1;
        } else {
            *pos += adv;
        }
    }
}

void mts_set_midtick_pregate(MidTickPreGateFn fn) noexcept {
    g_midtick_pregate_fn.store(fn, std::memory_order_release);
}

bool mts_check_midtick_pregate() noexcept {
    MidTickPreGateFn fn = g_midtick_pregate_fn.load(std::memory_order_acquire);
    return fn ? fn() : true;
}

} // namespace mts
