#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Deterministic macOS arm64 Release Candidate Packager (Stellaris v4.6.2 / 9281)
# Verifies Mach-O arm64 slice, system-only dylib links, and ad-hoc code signature,
# then packages flat 9-entry `stellaris_mt_v462_macos_arm64.zip` preserving 0755
# executable permissions and emits `CANDIDATE_MANIFEST_MACOS.json`.
# ==============================================================================

REPO_ROOT=""
DYLIB_PATH=""
OUT_DIR=""
COMMIT_SHA=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --repo-root)
            REPO_ROOT="$2"
            shift 2
            ;;
        --dylib)
            DYLIB_PATH="$2"
            shift 2
            ;;
        --out-dir)
            OUT_DIR="$2"
            shift 2
            ;;
        --commit-sha)
            COMMIT_SHA="$2"
            shift 2
            ;;
        *)
            echo "[FAIL] Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$REPO_ROOT" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
fi
if [[ -z "$DYLIB_PATH" ]]; then
    DYLIB_PATH="${REPO_ROOT}/mt/build_macos/libstellaris_mt.dylib"
fi
if [[ -z "$OUT_DIR" ]]; then
    echo "[FAIL] --out-dir is required" >&2
    exit 2
fi
if [[ -z "$COMMIT_SHA" ]]; then
    COMMIT_SHA="$(git -C "$REPO_ROOT" rev-parse HEAD)"
fi
COMMIT_SHA="$(printf '%s' "$COMMIT_SHA" | tr '[:upper:]' '[:lower:]')"
if [[ ! "$COMMIT_SHA" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    echo "[FAIL] Invalid 40/64-char git commit SHA: '$COMMIT_SHA'" >&2
    exit 1
fi

if [[ ! -f "$DYLIB_PATH" ]]; then
    echo "[FAIL] Candidate dylib not found: $DYLIB_PATH" >&2
    exit 1
fi

# Parse mts::kMtsPluginVersion from mt/src/version_info.h
VER_HEADER="${REPO_ROOT}/mt/src/version_info.h"
PLUGIN_VERSION="$(sed -n 's/.*kMtsPluginVersion[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$VER_HEADER" | head -n 1)"
if [[ -z "$PLUGIN_VERSION" ]]; then
    echo "[FAIL] Could not parse kMtsPluginVersion from $VER_HEADER" >&2
    exit 1
fi

# 1. Mach-O arm64 binary, dynamic link allowlist, and ad-hoc signature verification
FILE_DESC="$(file -b "$DYLIB_PATH")"
echo "  Dylib file : $FILE_DESC"
if [[ "$FILE_DESC" != *"Mach-O 64-bit dynamically linked shared library arm64"* ]]; then
    echo "[FAIL] Expected Mach-O 64-bit dynamically linked shared library arm64, got: $FILE_DESC" >&2
    exit 1
fi

echo "  Checking otool -L allowlist (/usr/lib/* and /System/Library/Frameworks/* only)..."
while IFS= read -r dep; do
    dep_trimmed="$(printf '%s' "$dep" | sed 's/^[[:space:]]*//;s/[[:space:]]*(compatibility.*$//')"
    [[ -z "$dep_trimmed" ]] && continue
    [[ "$dep_trimmed" == "$DYLIB_PATH" ]] && continue
    [[ "$dep_trimmed" == *"/libstellaris_mt.dylib" ]] && continue
    case "$dep_trimmed" in
        /usr/lib/*|/System/Library/Frameworks/*)
            ;;
        *)
            echo "[FAIL] Disallowed non-system Mach-O dependency in dylib: $dep_trimmed" >&2
            exit 1
            ;;
    esac
done < <(otool -L "$DYLIB_PATH" | tail -n +2)

mkdir -p "$OUT_DIR"
STAGE_DIR="${OUT_DIR}/_stage_macos_flat"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

cp "$DYLIB_PATH" "${STAGE_DIR}/libstellaris_mt.dylib"
chmod 755 "${STAGE_DIR}/libstellaris_mt.dylib"
codesign --force --sign - "${STAGE_DIR}/libstellaris_mt.dylib"
codesign --verify --verbose=2 "${STAGE_DIR}/libstellaris_mt.dylib"

cp "${REPO_ROOT}/mt/dist/stellaris_mt_macos.ini.example" "${STAGE_DIR}/stellaris_mt.ini"
cp "${REPO_ROOT}/mt/dist/stellaris_mt_macos.ini.example" "${STAGE_DIR}/stellaris_mt_macos.ini.example"
cp "${REPO_ROOT}/mt/dist/install_macos.sh" "${STAGE_DIR}/install_macos.sh"
cp "${REPO_ROOT}/mt/dist/run_stellaris_mt_macos.command" "${STAGE_DIR}/run_stellaris_mt_macos.command"
cp "${REPO_ROOT}/mt/dist/INSTALL_MACOS.md" "${STAGE_DIR}/INSTALL_MACOS.md"
cp "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/LICENSE"
cp "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" "${STAGE_DIR}/THIRD_PARTY_NOTICES.md"

chmod 755 "${STAGE_DIR}/install_macos.sh" "${STAGE_DIR}/run_stellaris_mt_macos.command"
chmod 644 "${STAGE_DIR}/stellaris_mt.ini" \
          "${STAGE_DIR}/stellaris_mt_macos.ini.example" \
          "${STAGE_DIR}/INSTALL_MACOS.md" \
          "${STAGE_DIR}/LICENSE" \
          "${STAGE_DIR}/THIRD_PARTY_NOTICES.md"

DYLIB_SHA256="$(shasum -a 256 "${STAGE_DIR}/libstellaris_mt.dylib" | awk '{print tolower($1)}')"
printf '%s  libstellaris_mt.dylib\n' "$DYLIB_SHA256" > "${STAGE_DIR}/SHA256SUMS.txt"
chmod 644 "${STAGE_DIR}/SHA256SUMS.txt"

ZIP_NAME="stellaris_mt_v462_macos_arm64.zip"
ZIP_PATH="${OUT_DIR}/${ZIP_NAME}"
rm -f "$ZIP_PATH"

(
    cd "$STAGE_DIR"
    zip -q -9 -X "$ZIP_PATH" \
        libstellaris_mt.dylib \
        stellaris_mt.ini \
        stellaris_mt_macos.ini.example \
        install_macos.sh \
        run_stellaris_mt_macos.command \
        INSTALL_MACOS.md \
        LICENSE \
        THIRD_PARTY_NOTICES.md \
        SHA256SUMS.txt
)

# Verify flat root 9-entry archive contract (zero nested folders)
ENTRIES=()
while IFS= read -r entry; do
    [[ -n "$entry" ]] && ENTRIES+=("$entry")
done < <(unzip -Z1 "$ZIP_PATH")

EXPECTED=(
    "libstellaris_mt.dylib"
    "stellaris_mt.ini"
    "stellaris_mt_macos.ini.example"
    "install_macos.sh"
    "run_stellaris_mt_macos.command"
    "INSTALL_MACOS.md"
    "LICENSE"
    "THIRD_PARTY_NOTICES.md"
    "SHA256SUMS.txt"
)

if [[ "${#ENTRIES[@]}" -ne "${#EXPECTED[@]}" ]]; then
    echo "[FAIL] Expected ${#EXPECTED[@]} flat entries in ${ZIP_NAME}, got ${#ENTRIES[@]}: ${ENTRIES[*]}" >&2
    exit 1
fi
for exp in "${EXPECTED[@]}"; do
    found=0
    for act in "${ENTRIES[@]}"; do
        if [[ "$act" == "$exp" ]]; then
            found=1
            break
        fi
    done
    if [[ "$found" -ne 1 ]]; then
        echo "[FAIL] Missing expected flat root entry '$exp' in ${ZIP_NAME}" >&2
        exit 1
    fi
done

cp "${STAGE_DIR}/libstellaris_mt.dylib" "${OUT_DIR}/libstellaris_mt.dylib"
ZIP_SHA256="$(shasum -a 256 "$ZIP_PATH" | awk '{print tolower($1)}')"
printf '%s  libstellaris_mt.dylib\n%s  %s\n' "$DYLIB_SHA256" "$ZIP_SHA256" "$ZIP_NAME" > "${OUT_DIR}/SHA256SUMS_MACOS.txt"

cat > "${OUT_DIR}/CANDIDATE_MANIFEST_MACOS.json" <<EOF
{
  "schema_version": 1,
  "platform": "macos-arm64",
  "supported_target": "Stellaris v4.6.2 (9281) ONLY",
  "commit_sha": "${COMMIT_SHA}",
  "plugin_version": "${PLUGIN_VERSION}",
  "zip_name": "${ZIP_NAME}",
  "dylib_sha256": "${DYLIB_SHA256}",
  "zip_sha256": "${ZIP_SHA256}",
  "entry_count": ${#ENTRIES[@]}
}
EOF

rm -rf "$STAGE_DIR"
echo "[PASS] Packaged macOS arm64 candidate in ${OUT_DIR}:"
echo "       commit_sha            = ${COMMIT_SHA}"
echo "       plugin_version        = ${PLUGIN_VERSION}"
echo "       libstellaris_mt.dylib = ${DYLIB_SHA256}"
echo "       ${ZIP_NAME} = ${ZIP_SHA256}"
