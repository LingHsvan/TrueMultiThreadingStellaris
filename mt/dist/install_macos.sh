#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# TrueMultiThreadingStellaris — Zero-Resign macOS Apple Silicon Installer
# Installs libstellaris_mt.dylib, stellaris_mt.ini, and run_stellaris_mt_macos.command
# into a clean support directory WITHOUT modifying or re-signing Stellaris.app,
# and prints the exact 1-line Steam Launch Option for your Mac's P-core count.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_DIR="${HOME}/Library/Application Support/Stellaris_MT"
APP_OVERRIDE=""
FORCE_INI=0
UNINSTALL=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: ./mt/dist/install_macos.sh [options]

Options:
  --dest <dir>     Install directory (default: ~/Library/Application Support/Stellaris_MT)
  --app <path>     Explicit path to Steam stellaris.app
  --force-ini      Overwrite existing stellaris_mt.ini with stellaris_mt_macos.ini.example
  --uninstall      Remove installed Stellaris_MT files from --dest
  --dry-run        Validate prerequisites and print planned actions without copying files
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dest)
            if [[ $# -lt 2 ]]; then
                echo "[FAIL] --dest requires a directory path" >&2
                exit 2
            fi
            INSTALL_DIR="$2"
            shift 2
            ;;
        --app)
            if [[ $# -lt 2 ]]; then
                echo "[FAIL] --app requires a path to stellaris.app" >&2
                exit 2
            fi
            APP_OVERRIDE="$2"
            shift 2
            ;;
        --force-ini)
            FORCE_INI=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[FAIL] Unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "[FAIL] install_macos.sh must be run on macOS (Darwin), got: $(uname -s)" >&2
    exit 1
fi

if [[ "$UNINSTALL" -eq 1 ]]; then
    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[DRY-RUN] Would remove: ${INSTALL_DIR}"
        exit 0
    fi
    rm -rf "$INSTALL_DIR"
    echo "[OK] Removed ${INSTALL_DIR}. Clear your Steam Launch Options if set. Zero game files were modified."
    exit 0
fi

if [[ "$(uname -m)" != "arm64" && "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" != "1" ]]; then
    echo "[FAIL] Apple Silicon (arm64) Mac required; detected: $(uname -m)" >&2
    exit 1
fi

# Locate or build libstellaris_mt.dylib
DYLIB_SRC=""
for cand in \
    "${SCRIPT_DIR}/libstellaris_mt.dylib" \
    "${MT_DIR}/build_macos/libstellaris_mt.dylib"; do
    if [[ -f "$cand" ]]; then
        DYLIB_SRC="$cand"
        break
    fi
done

if [[ -z "$DYLIB_SRC" && -f "${MT_DIR}/build_macos.sh" && "$DRY_RUN" -eq 0 ]]; then
    echo "[INFO] libstellaris_mt.dylib not built yet — building via ${MT_DIR}/build_macos.sh..."
    bash "${MT_DIR}/build_macos.sh"
    if [[ -f "${MT_DIR}/build_macos/libstellaris_mt.dylib" ]]; then
        DYLIB_SRC="${MT_DIR}/build_macos/libstellaris_mt.dylib"
    fi
fi

if [[ -z "$DYLIB_SRC" && "$DRY_RUN" -eq 0 ]]; then
    echo "[FAIL] Could not find or build libstellaris_mt.dylib." >&2
    exit 1
fi

INI_EXAMPLE="${SCRIPT_DIR}/stellaris_mt_macos.ini.example"
LAUNCHER_SRC="${SCRIPT_DIR}/run_stellaris_mt_macos.command"
if [[ ! -f "$INI_EXAMPLE" || ! -f "$LAUNCHER_SRC" ]]; then
    echo "[FAIL] Missing distribution templates in ${SCRIPT_DIR}" >&2
    exit 1
fi

# Auto-detect Steam stellaris.app (read-only; never modified or re-signed)
find_stellaris_app() {
    local candidates=()
    if [[ -n "$APP_OVERRIDE" ]]; then
        candidates+=("$APP_OVERRIDE")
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
P_CORES="$(sysctl -n hw.perflevel0.physicalcpu 2>/dev/null || true)"
if [[ -z "$P_CORES" || ! "$P_CORES" =~ ^[0-9]+$ || "$P_CORES" -lt 1 ]]; then
    P_CORES="$(sysctl -n hw.physicalcpu 2>/dev/null || echo 8)"
fi
E_CORES="$(sysctl -n hw.perflevel1.physicalcpu 2>/dev/null || echo 0)"

DEST_DYLIB="${INSTALL_DIR}/libstellaris_mt.dylib"
DEST_INI="${INSTALL_DIR}/stellaris_mt.ini"
DEST_CMD="${INSTALL_DIR}/run_stellaris_mt_macos.command"
STEAM_LAUNCH_OPTION="DYLD_INSERT_LIBRARIES=\"${DEST_DYLIB}\" %command% -threads=${P_CORES}"

if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Target install dir : ${INSTALL_DIR}"
    echo "[DRY-RUN] Detected app       : ${APP_PATH:-<not found>}"
    echo "[DRY-RUN] CPU P/E cores      : ${P_CORES}P + ${E_CORES}E"
    echo "[DRY-RUN] Steam Launch Option: ${STEAM_LAUNCH_OPTION}"
    exit 0
fi

mkdir -p "$INSTALL_DIR"
# Remove existing Mach-O vnode before copying to prevent APFS ubc_cs_blob code-signature cache invalidation on upgrade
rm -f "$DEST_DYLIB" "$DEST_CMD"
cp "$DYLIB_SRC" "$DEST_DYLIB"
cp "$LAUNCHER_SRC" "$DEST_CMD"
chmod 755 "$DEST_DYLIB" "$DEST_CMD"

if [[ ! -f "$DEST_INI" || "$FORCE_INI" -eq 1 ]]; then
    cp -f "$INI_EXAMPLE" "$DEST_INI"
    echo "[OK] Installed default config -> ${DEST_INI}"
else
    echo "[OK] Preserved existing config -> ${DEST_INI} (pass --force-ini to overwrite)"
fi

# Strip Gatekeeper quarantine attribute if extracted from a downloaded archive
xattr -d com.apple.quarantine "$DEST_DYLIB" "$DEST_CMD" "$DEST_INI" 2>/dev/null || true

echo ""
echo "=== TrueMultiThreadingStellaris Installed (Zero Game Files Modified) ==="
echo "  Target Scope   : Stellaris v4.6.2 (9281) Apple Silicon arm64 ONLY"
echo "  Install Dir    : ${INSTALL_DIR}"
echo "  Dylib          : ${DEST_DYLIB}"
echo "  Config         : ${DEST_INI}"
echo "  Launcher       : ${DEST_CMD}"
echo "  Detected Game  : ${APP_PATH:-<not found; install via Steam or pass --app>}"
echo "  Apple Silicon  : ${P_CORES} P-core(s) + ${E_CORES} E-core(s)"
echo ""
echo "Option A — Launch through Steam (recommended; paste into Steam -> Stellaris -> Properties -> Launch Options):"
echo "  ${STEAM_LAUNCH_OPTION}"
echo ""
echo "Option B — Launch directly (auto-sets DYLD_INSERT_LIBRARIES, -threads=${P_CORES}, and -NSAppSleepDisabled YES):"
echo "  open \"${DEST_CMD}\""
echo ""
echo "Uninstall anytime: bash \"$0\" --uninstall"
