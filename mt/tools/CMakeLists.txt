if(NOT WIN32)
    return()
endif()

# Standalone multi-thread x64 stack-walk profiler (dbghelp & winmm strictly scoped here, NEVER in stellaris_mt.dll)
# Note: rip_profiler.cpp defines WIN32_LEAN_AND_MEAN and NOMINMAX internally before <windows.h>.
add_executable(rip_profiler "${CMAKE_CURRENT_SOURCE_DIR}/rip_profiler.cpp")
target_compile_options(rip_profiler PRIVATE /W4)
target_link_libraries(rip_profiler PRIVATE
    dbghelp
    winmm
    kernel32
)
set_target_properties(rip_profiler PROPERTIES
    OUTPUT_NAME "rip_profiler"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tools"
)
