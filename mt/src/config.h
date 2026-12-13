#pragma once

#include <cstddef>
#include <cstdint>
#include <windows.h>

namespace mts {

struct IniLoadResult {
    bool     found                        = false;
    uint32_t keys_loaded                  = 0; // MTS_* keys applied via SetEnvironmentVariableA
    uint32_t keys_skipped_env             = 0; // MTS_* keys skipped because already set in process env
    uint32_t keys_ignored                 = 0; // non-MTS_* keys, empty values, or malformed lines
    uint32_t duplicate_keys_overridden    = 0; // duplicate MTS_* keys within same INI file overridden by later line
    uint32_t lines_parsed                 = 0;
    char     ini_path_utf8[MAX_PATH * 3]  = {};
    char     skipped_keys_sample[256]     = {}; // Comma-separated sample of keys skipped due to pre-existing env vars
};

// Parse an in-memory INI buffer and apply MTS_* keys via SetEnvironmentVariableA
// ONLY when the key is NOT already set in the current process environment.
// Later duplicate keys within the same INI buffer override earlier lines in that buffer,
// while any pre-existing process environment variable ALWAYS takes strict precedence.
IniLoadResult config_apply_ini_buffer(const char* data, size_t len);

// Read and apply an INI file at `ini_path`. If the file does not exist or cannot be opened,
// returns result with found=false and zero side effects.
IniLoadResult config_load_ini_file(const wchar_t* ini_path);

// Locate `stellaris_mt.ini` in the same directory as `dll_mod` (via GetModuleFileNameW)
// and apply it with strict env-var-wins precedence.
IniLoadResult config_load_ini_for_module(HMODULE dll_mod);

} // namespace mts
