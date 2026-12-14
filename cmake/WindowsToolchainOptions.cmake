include_guard(GLOBAL)

if(NOT WIN32)
    message(FATAL_ERROR "WindowsToolchainOptions.cmake may only be included on Windows.")
endif()

if(NOT MSVC OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    message(FATAL_ERROR
        "Windows builds require the Microsoft Visual C++ (MSVC cl.exe) toolchain, "
        "got '${CMAKE_CXX_COMPILER_ID}'. Initialize vcvars64.bat before configuring."
    )
endif()

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR
        "Windows builds require a 64-bit x64 MSVC toolchain (sizeof(void*) == 8, got ${CMAKE_SIZEOF_VOID_P}). "
        "Run CMake from an 'x64 Native Tools Command Prompt for VS' or after calling vcvars64.bat."
    )
endif()

set(_mts_arch_probe "${CMAKE_CXX_COMPILER_ARCHITECTURE_ID}")
if(NOT _mts_arch_probe)
    set(_mts_arch_probe "${CMAKE_SYSTEM_PROCESSOR}")
endif()
if(NOT _mts_arch_probe MATCHES "^(x64|X64|AMD64|amd64|x86_64)$")
    message(FATAL_ERROR
        "Unsupported Windows target architecture '${_mts_arch_probe}'. "
        "TrueMultiThreadingStellaris on Windows requires x64 (AMD64)."
    )
endif()
unset(_mts_arch_probe)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Build type" FORCE)
endif()

# Enforce bit-exact gameplay parity & static CRT invariants:
# reject forbidden global fast-math, AVX2, LTO (/GL /LTCG), or dynamic CRT (/MD) overrides.
foreach(_mts_flag_var IN ITEMS
    CMAKE_C_FLAGS
    CMAKE_C_FLAGS_RELEASE
    CMAKE_CXX_FLAGS
    CMAKE_CXX_FLAGS_RELEASE
    CMAKE_SHARED_LINKER_FLAGS
    CMAKE_SHARED_LINKER_FLAGS_RELEASE
    CMAKE_EXE_LINKER_FLAGS
    CMAKE_EXE_LINKER_FLAGS_RELEASE
)
    if(DEFINED ${_mts_flag_var})
        if("${${_mts_flag_var}}" MATCHES "(^|[ \t])[-/](fp:fast|arch:AVX|GL|LTCG|MDd?)($|[ \t:])")
            message(FATAL_ERROR
                "Forbidden global compiler/linker flag detected in ${_mts_flag_var}='${${_mts_flag_var}}'. "
                "Global /fp:fast, /arch:AVX*, /GL, /LTCG, and /MD are prohibited."
            )
        endif()
    endif()
endforeach()
unset(_mts_flag_var)

# Static CRT (/MT) so version.dll never imports VCRUNTIME140.dll / MSVCP140.dll / api-ms-win-crt-*.dll.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Canonical baseline flags matching mt/build.bat (no global /fp:fast, /arch:AVX2, or /GL).
set(CMAKE_C_FLAGS "/nologo")
set(CMAKE_C_FLAGS_RELEASE "/O2 /Oi /DNDEBUG")

set(CMAKE_CXX_FLAGS "/nologo /EHsc")
set(CMAKE_CXX_FLAGS_RELEASE "/O2 /Oi /DNDEBUG")

set(CMAKE_ASM_MASM_FLAGS "/nologo")
set(CMAKE_ASM_MASM_FLAGS_RELEASE "")

set(CMAKE_SHARED_LINKER_FLAGS "/nologo /MACHINE:X64")
set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "/INCREMENTAL:NO /OPT:REF /OPT:ICF")

set(CMAKE_EXE_LINKER_FLAGS "/nologo /MACHINE:X64")
set(CMAKE_EXE_LINKER_FLAGS_RELEASE "/INCREMENTAL:NO /OPT:REF /OPT:ICF")

# Prevent CMake's default Windows library list (shell32, ole32, gdi32, etc.) from polluting link lines;
# every target links its exact Win32 import libraries matching mt/build.bat.
set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_CXX_STANDARD_LIBRARIES "")
