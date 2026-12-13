#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# TrueMultiThreadingStellaris — macOS arm64 (Apple Silicon) Build & Test Script
# Zero external dependencies beyond Apple Xcode Command Line Tools (clang++).
# Compiles mt/src/macos/*.cpp -> mt/build_macos/libstellaris_mt.dylib
# Optional --test builds & runs every mt/test/macos/test_mac_*.cpp in /tmp.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAC_SRC_DIR="${SCRIPT_DIR}/src/macos"
MAC_TEST_DIR="${SCRIPT_DIR}/test/macos"
BUILD_DIR="${SCRIPT_DIR}/build_macos"
OBJ_DIR="${BUILD_DIR}/obj"
OUT_DYLIB="${BUILD_DIR}/libstellaris_mt.dylib"

DO_BUILD=1
DO_TEST=0
DO_CLEAN=0
TEST_FILTER=""

usage() {
    cat <<'EOF'
Usage: ./mt/build_macos.sh [options]

Options:
  (default)          Build mt/build_macos/libstellaris_mt.dylib
  --build            Build mt/build_macos/libstellaris_mt.dylib
  --test             Build libstellaris_mt.dylib and run all mt/test/macos/test_mac_*.cpp suites
  --test-only        Run mt/test/macos/test_mac_*.cpp suites in a hermetic /tmp scratch dir
  --filter <substr>  With --test/--test-only, run only matching test_mac_* suites
  --clean            Remove mt/build_macos/ build artifacts before building (or exit if alone)
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build)
            DO_BUILD=1
            shift
            ;;
        --test)
            DO_BUILD=1
            DO_TEST=1
            shift
            ;;
        --test-only)
            DO_BUILD=0
            DO_TEST=1
            shift
            ;;
        --filter)
            if [[ $# -lt 2 ]]; then
                echo "[FAIL] --filter requires a substring argument" >&2
                exit 2
            fi
            TEST_FILTER="$2"
            shift 2
            ;;
        --clean)
            DO_CLEAN=1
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
    echo "[FAIL] build_macos.sh must be run on macOS (Darwin), got: $(uname -s)" >&2
    exit 1
fi

if ! command -v clang++ >/dev/null 2>&1; then
    echo "[FAIL] clang++ not found. Install Apple Xcode Command Line Tools: xcode-select --install" >&2
    exit 1
fi

if [[ "$DO_CLEAN" -eq 1 ]]; then
    rm -rf "$BUILD_DIR"
    if [[ "$DO_BUILD" -eq 0 && "$DO_TEST" -eq 0 ]]; then
        echo "[OK] Cleaned $BUILD_DIR"
        exit 0
    fi
fi

CXX="clang++"
COMMON_CXXFLAGS=(
    -std=c++20
    -O3
    -march=armv8.5-a+lse
    -arch arm64
    -Wall
    -Wextra
    -Wno-unused-parameter
    -I"${MAC_SRC_DIR}"
)
DYLIB_CXXFLAGS=(
    "${COMMON_CXXFLAGS[@]}"
    -fvisibility=hidden
)
LINK_FRAMEWORKS=(
    -lobjc
    -framework CoreFoundation
    -framework Foundation
)

shopt -s nullglob
ALL_SRCS=("${MAC_SRC_DIR}"/*.cpp)
shopt -u nullglob

if [[ ${#ALL_SRCS[@]} -eq 0 ]]; then
    echo "[FAIL] No C++ sources found under ${MAC_SRC_DIR}" >&2
    exit 1
fi

NON_ENTRY_SRCS=()
for src in "${ALL_SRCS[@]}"; do
    base="$(basename "$src")"
    if [[ "$base" != "mac_entry.cpp" ]]; then
        NON_ENTRY_SRCS+=("$src")
    fi
done

if [[ "$DO_BUILD" -eq 1 ]]; then
    mkdir -p "$OBJ_DIR"
    # Never leave a stray stellaris_mt.ini inside build_macos/ (breaks module-relative INI tests)
    rm -f "${BUILD_DIR}/stellaris_mt.ini"

    echo "=== [1/2] Compiling ${#ALL_SRCS[@]} macOS arm64 source(s) ==="
    DYLIB_OBJS=()
    for src in "${ALL_SRCS[@]}"; do
        stem="$(basename "$src" .cpp)"
        obj="${OBJ_DIR}/${stem}.o"
        echo "  CXX ${stem}.cpp"
        "$CXX" "${DYLIB_CXXFLAGS[@]}" -c "$src" -o "$obj"
        DYLIB_OBJS+=("$obj")
    done

    echo "=== [2/2] Linking ${OUT_DYLIB} ==="
    "$CXX" "${DYLIB_CXXFLAGS[@]}" -dynamiclib \
        -Wl,-install_name,@rpath/libstellaris_mt.dylib \
        "${DYLIB_OBJS[@]}" \
        "${LINK_FRAMEWORKS[@]}" \
        -o "$OUT_DYLIB"

    echo "[OK] Built ${OUT_DYLIB} ($(wc -c < "$OUT_DYLIB" | tr -d ' ') bytes)"
    if command -v file >/dev/null 2>&1; then
        file "$OUT_DYLIB"
    fi
fi

if [[ "$DO_TEST" -eq 1 ]]; then
    shopt -s nullglob
    TEST_SRCS=("${MAC_TEST_DIR}"/test_mac_*.cpp)
    shopt -u nullglob

    if [[ ${#TEST_SRCS[@]} -eq 0 ]]; then
        echo "[FAIL] No test suites found matching ${MAC_TEST_DIR}/test_mac_*.cpp" >&2
        exit 1
    fi

    SCRATCH_DIR="/tmp/mts_mac_test_$$"
    TEST_OBJ_DIR="${SCRATCH_DIR}/obj"
    mkdir -p "$TEST_OBJ_DIR"
    cleanup_test_scratch() {
        rm -rf "$SCRATCH_DIR"
    }
    trap cleanup_test_scratch EXIT

    echo ""
    echo "=== [Test Prep] Compiling ${#NON_ENTRY_SRCS[@]} module object(s) in hermetic ${SCRATCH_DIR} ==="
    TEST_MOD_OBJS=()
    for src in "${NON_ENTRY_SRCS[@]}"; do
        stem="$(basename "$src" .cpp)"
        obj="${TEST_OBJ_DIR}/${stem}.o"
        "$CXX" "${COMMON_CXXFLAGS[@]}" -c "$src" -o "$obj"
        TEST_MOD_OBJS+=("$obj")
    done

    PASS_COUNT=0
    FAIL_COUNT=0
    TOTAL_COUNT=0

    echo "=== [Test Run] Running macOS arm64 unit test suites ==="
    for tsrc in "${TEST_SRCS[@]}"; do
        tname="$(basename "$tsrc" .cpp)"
        if [[ -n "$TEST_FILTER" && "$tname" != *"$TEST_FILTER"* ]]; then
            continue
        fi
        TOTAL_COUNT=$((TOTAL_COUNT + 1))
        tdir="${SCRATCH_DIR}/${tname}_run"
        mkdir -p "$tdir"
        tbin="${tdir}/${tname}"

        echo "--- [${tname}] compiling ---"
        if ! "$CXX" "${COMMON_CXXFLAGS[@]}" "$tsrc" "${TEST_MOD_OBJS[@]}" \
            "${LINK_FRAMEWORKS[@]}" -lpthread -o "$tbin"; then
            echo "[FAIL] ${tname}: compilation failed"
            FAIL_COUNT=$((FAIL_COUNT + 1))
            continue
        fi

        echo "--- [${tname}] executing ---"
        if (cd "$tdir" && "$tbin"); then
            echo "[PASS] ${tname}"
            PASS_COUNT=$((PASS_COUNT + 1))
        else
            rc=$?
            echo "[FAIL] ${tname} exited with code ${rc}"
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
    done

    echo ""
    echo "=== macOS Test Summary: PASS=${PASS_COUNT} FAIL=${FAIL_COUNT} TOTAL=${TOTAL_COUNT} ==="
    if [[ "$TOTAL_COUNT" -eq 0 ]]; then
        echo "[FAIL] Filter '${TEST_FILTER}' matched 0 test suites" >&2
        exit 1
    fi
    if [[ "$FAIL_COUNT" -ne 0 ]]; then
        exit 1
    fi
fi
