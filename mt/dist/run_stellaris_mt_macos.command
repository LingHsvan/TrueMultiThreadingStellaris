#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# TrueMultiThreadingStellaris — Zero-Resign macOS Apple Silicon Launcher
# Auto-detects Steam stellaris.app, reads P-core count (hw.perflevel0.physicalcpu),
# injects libstellaris_mt.dylib via DYLD_INSERT_LIBRARIES without modifying or
# re-signing Stellaris.app, and disables App Nap (-NSAppSleepDisabled YES).
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PRINT_LAUNCH_OPTION=0
APP_OVERRIDE=""
PASS_ARGS=()

usage() {
    cat <<'EOF'
Usage: run_stellaris_mt_macos.command [options] [-- stellaris_args...]

Options:
  --app <path>            Explicit path to stellaris.app
  --print-launch-option   Print Steam Launch Option and exit without launching Stellaris
  --dry-run               Alias for --print-launch-option
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --app)
            if [[ $# -lt 2 ]]; then
                echo "[FAIL] --app requires a path to stellaris.app" >&2
                exit 2
            fi
            APP_OVERRIDE="$2"
            shift 2
            ;;
        --print-launch-option|--dry-run)
            PRINT_LAUNCH_OPTION=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            PASS_ARGS+=("$@")
            break
            ;;
        *)
            PASS_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "[FAIL] This launcher is only for macOS (Darwin)." >&2
    exit 1
fi

if [[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" == "1" ]]; then
    echo "[WARN] Running inside Rosetta 2 x86_64 shell; Stellaris should be launched natively on arm64." >&2
fi

# Locate libstellaris_mt.dylib
DYLIB_PATH=""
for cand in \
    "${MTS_DYLIB_PATH:-}" \
    "${SCRIPT_DIR}/libstellaris_mt.dylib" \
    "${SCRIPT_DIR}/../build_macos/libstellaris_mt.dylib" \
    "${HOME}/Library/Application Support/Stellaris_MT/libstellaris_mt.dylib"; do
    if [[ -n "$cand" && -f "$cand" ]]; then
        DYLIB_PATH="$(cd "$(dirname "$cand")" && pwd)/$(basename "$cand")"
        break
    fi
done

if [[ -z "$DYLIB_PATH" ]]; then
    echo "[FAIL] Could not locate libstellaris_mt.dylib." >&2
    echo "       Build it with ./mt/build_macos.sh or place it next to $(basename "$0")." >&2
    exit 1
fi

# Locate stellaris_mt.ini (auto-loaded from dylib directory unless MTS_CONFIG_PATH is already set)
DYLIB_DIR="$(dirname "$DYLIB_PATH")"
if [[ -z "${MTS_CONFIG_PATH:-}" ]]; then
    if [[ -f "${SCRIPT_DIR}/stellaris_mt.ini" ]]; then
        export MTS_CONFIG_PATH="${SCRIPT_DIR}/stellaris_mt.ini"
    elif [[ -f "${DYLIB_DIR}/stellaris_mt.ini" ]]; then
        export MTS_CONFIG_PATH="${DYLIB_DIR}/stellaris_mt.ini"
    fi
fi

# Auto-detect Steam stellaris.app (including extra SteamLibrary folders in libraryfolders.vdf)
find_stellaris_app() {
    local candidates=()
    if [[ -n "$APP_OVERRIDE" ]]; then
        candidates+=("$APP_OVERRIDE")
    fi
    if [[ -n "${STELLARIS_APP:-}" ]]; then
        candidates+=("$STELLARIS_APP")
    fi
    candidates+=(
        "${HOME}/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app"
        "${HOME}/Library/Application Support/Steam/steamapps/common/Stellaris/Stellaris.app"
        "/Applications/Stellaris.app"
        "/Applications/stellaris.app"
    )

    local vdf="${HOME}/Library/Application Support/Steam/steamapps/libraryfolders.vdf"
    if [[ -f "$vdf" ]]; then
        while IFS= read -r lib_path; do
            candidates+=(
                "${lib_path}/steamapps/common/Stellaris/stellaris.app"
                "${lib_path}/steamapps/common/Stellaris/Stellaris.app"
            )
        done < <(sed -n 's/^[[:space:]]*"path"[[:space:]]*"\([^"]*\)".*/\1/p' "$vdf")
    fi

    for app in "${candidates[@]}"; do
        if [[ -n "$app" && -x "${app}/Contents/MacOS/stellaris" ]]; then
            echo "$app"
            return 0
        fi
    done
    return 1
}

APP_PATH="$(find_stellaris_app || true)"
if [[ -z "$APP_PATH" ]]; then
    echo "[FAIL] Could not locate Steam stellaris.app." >&2
    echo "       Pass --app /path/to/stellaris.app or set STELLARIS_APP." >&2
    exit 1
fi

STELLARIS_BIN="${APP_PATH}/Contents/MacOS/stellaris"
GAME_DIR="$(dirname "$APP_PATH")"

# Read optimal P-core thread count for Clausewitz (-threads=<P>)
P_CORES="$(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || true)"
if [[ -z "$P_CORES" || ! "$P_CORES" =~ ^[0-9]+$ || "$P_CORES" -lt 1 ]]; then
    P_CORES="$(sysctl -n hw.physicalcpu 2>/dev/null || echo 8)"
fi
E_CORES="$(sysctl -n hw.perflevel1.physicalcpu 2>/dev/null || echo 0)"

STEAM_LAUNCH_OPTION="DYLD_INSERT_LIBRARIES=\"${DYLIB_PATH}\" %command% -threads=${P_CORES}"

echo "=== TrueMultiThreadingStellaris (macOS Apple Silicon arm64) ==="
echo "  Dylib          : ${DYLIB_PATH}"
if [[ -n "${MTS_CONFIG_PATH:-}" ]]; then
    echo "  Config         : ${MTS_CONFIG_PATH}"
else
    echo "  Config         : <none> (copy stellaris_mt_macos.ini.example -> ${DYLIB_DIR}/stellaris_mt.ini to enable optimizations)"
fi
echo "  App Bundle     : ${APP_PATH} (zero-resign)"
echo "  CPU Topology   : ${P_CORES} P-core(s) + ${E_CORES} E-core(s) -> -threads=${P_CORES}"
echo ""
echo "  Steam Launch Option (paste into Steam -> Stellaris -> Properties -> Launch Options):"
echo "    ${STEAM_LAUNCH_OPTION}"
echo ""

if [[ "$PRINT_LAUNCH_OPTION" -eq 1 ]]; then
    exit 0
fi

# Append -threads=<P> and -NSAppSleepDisabled YES if caller did not already provide them
HAS_THREADS=0
HAS_SLEEP_FLAG=0
if [[ ${#PASS_ARGS[@]} -gt 0 ]]; then
    for a in "${PASS_ARGS[@]}"; do
        case "$a" in
            -threads=*) HAS_THREADS=1 ;;
            -NSAppSleepDisabled) HAS_SLEEP_FLAG=1 ;;
        esac
    done
fi

LAUNCH_ARGS=()
if [[ "$HAS_SLEEP_FLAG" -eq 0 ]]; then
    LAUNCH_ARGS+=(-NSAppSleepDisabled YES)
fi
if [[ "$HAS_THREADS" -eq 0 ]]; then
    LAUNCH_ARGS+=("-threads=${P_CORES}")
fi
if [[ ${#PASS_ARGS[@]} -gt 0 ]]; then
    LAUNCH_ARGS+=("${PASS_ARGS[@]}")
fi

cd "$GAME_DIR"
xattr -d com.apple.quarantine "$DYLIB_PATH" 2>/dev/null || true
export DYLD_INSERT_LIBRARIES="$DYLIB_PATH"
exec "$STELLARIS_BIN" "${LAUNCH_ARGS[@]}"
