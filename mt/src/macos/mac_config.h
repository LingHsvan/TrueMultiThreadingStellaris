#pragma once
#include "mac_module.h"
#include <cstddef>
#include <cstdint>

namespace mts::mac {

struct MacIniLoadResult {
    bool     found            = false;
    uint32_t keys_loaded      = 0; // MTS_* keys applied via setenv(k, v, 0)
    uint32_t keys_skipped_env = 0; // MTS_* keys skipped because already set in process env
    uint32_t keys_ignored     = 0; // non-MTS_* keys, empty values, or malformed lines
    uint32_t lines_parsed     = 0;
    char     ini_path[1024]   = {};
};

// Parse an in-memory INI buffer and apply `MTS_*` keys via `setenv(key, val, 0)`
// strictly preserving any pre-existing environment variables (env-var-wins precedence).
// Later duplicate keys within the same INI buffer override earlier lines in that buffer.
MacIniLoadResult mac_config_apply_ini_buffer(const char* data, size_t len) noexcept;

// Read and apply an INI file from `ini_path`. Returns `found = false` with zero side effects
// if the file does not exist or cannot be opened.
MacIniLoadResult mac_config_load_ini_file(const char* ini_path) noexcept;

// Load `MTS_CONFIG_PATH` (if set in environment) or `stellaris_mt.ini` located in the same
// directory as the `.dylib` containing `symbol_in_dylib` (resolved via `dladdr`).
MacIniLoadResult mac_config_load_default_ini(const void* symbol_in_dylib) noexcept;

// Initialize thread-safe timestamped logger from `MTS_MT_LOG` (and optional `MTS_LOG_PATH`).
// Accepted `MTS_MT_LOG` values:
//   - unset / "" / "0" / "false" / "off" / "no" -> logging disabled
//   - "1" / "true" / "on" / "yes" / "stderr"    -> log to stderr (or `MTS_LOG_PATH` if set)
//   - "stdout"                                  -> log to stdout
//   - any other string                          -> append to that file path
void mac_log_init() noexcept;

// Close owned log file descriptor (if any) and disable logging.
void mac_log_shutdown() noexcept;

// Returns true when `MTS_MT_LOG` logging is active.
bool mac_log_is_enabled() noexcept;

// Thread-safe timestamped logger (`cntvct_el0` elapsed ms + `pthread_threadid_np`).
// Signature matches `MacLogFn` in `mac_module.h`.
void mac_log(const char* fmt, ...) __attribute__((format(printf, 1, 2)));

// Format a 16-byte Mach-O UUID as canonical uppercase `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`
// into `out_buf` (must be >= 37 bytes).
void mac_format_uuid(const uint8_t uuid[16], char out_buf[37]) noexcept;

} // namespace mts::mac
