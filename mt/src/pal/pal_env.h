#pragma once

#include "pal_platform.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace mts {

inline bool mts_ascii_ieq(const char* a, const char* b) noexcept {
    if (!a || !b) return a == b;
    while (*a && *b) {
        unsigned char ca = static_cast<unsigned char>(*a++);
        unsigned char cb = static_cast<unsigned char>(*b++);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

inline bool mts_wide_ieq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return a == b;
    while (*a && *b) {
        wchar_t ca = *a++;
        wchar_t cb = *b++;
        if (ca >= L'A' && ca <= L'Z') ca = static_cast<wchar_t>(ca - L'A' + L'a');
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb - L'A' + L'a');
        if (ca != cb) return false;
    }
    return *a == L'\0' && *b == L'\0';
}

bool mts_env_get(const char* name, char* out, size_t out_cap) noexcept;
bool mts_env_set(const char* name, const char* value, bool overwrite = true) noexcept;
bool mts_env_unset(const char* name) noexcept;

} // namespace mts
