#pragma once

#include <cstddef>
#include <cstdint>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
using MtsModuleHandle = HMODULE;
#else
using MtsModuleHandle = void*;
#endif

#if defined(__APPLE__) && defined(__aarch64__)
#define MTS_MACOS_ARM64 1
#define MTS_CACHELINE_SIZE 128
#define MTS_PAGE_SIZE 16384
#else
#define MTS_MACOS_ARM64 0
#define MTS_CACHELINE_SIZE 64
#define MTS_PAGE_SIZE 4096
#endif

#if defined(_WIN32)
#define MTS_FASTCALL __fastcall
#define MTS_CDECL __cdecl
#else
#define MTS_FASTCALL
#define MTS_CDECL
#endif

#if defined(_MSC_VER)
#define MTS_FORCEINLINE __forceinline
#define MTS_NOINLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
#define MTS_FORCEINLINE inline __attribute__((always_inline))
#define MTS_NOINLINE __attribute__((noinline))
#else
#define MTS_FORCEINLINE inline
#define MTS_NOINLINE
#endif

#ifndef MTS_COUNTOF
#define MTS_COUNTOF(arr) (sizeof(arr) / sizeof((arr)[0]))
#endif
