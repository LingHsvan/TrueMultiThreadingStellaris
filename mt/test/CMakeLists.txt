set(MTS_TEST_BIN_DIR "${CMAKE_BINARY_DIR}/tests")
set(MTS_TEST_WD_ROOT "${CMAKE_BINARY_DIR}/test_wd")

# Enforce test_hook contract: NEVER allow a stray stellaris_mt.ini in test binary dir
file(REMOVE "${MTS_TEST_BIN_DIR}/stellaris_mt.ini")

if(WIN32)
    set(MTS_WIN_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/windows_test_suites.txt")
    if(NOT EXISTS "${MTS_WIN_MANIFEST}")
        message(FATAL_ERROR "Canonical Windows test manifest not found: ${MTS_WIN_MANIFEST}")
    endif()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${MTS_WIN_MANIFEST}")

    # Parse non-empty, non-comment suite names and reject empty/duplicate manifests
    file(STRINGS "${MTS_WIN_MANIFEST}" _mts_raw_lines)
    set(MTS_MANIFEST_SUITES "")
    set(_mts_seen_lower "")
    foreach(_raw_line IN LISTS _mts_raw_lines)
        string(REGEX REPLACE "#.*$" "" _clean_line "${_raw_line}")
        string(STRIP "${_clean_line}" _suite_name)
        if(_suite_name STREQUAL "")
            continue()
        endif()
        string(TOLOWER "${_suite_name}" _suite_lower)
        if("${_suite_lower}" IN_LIST _mts_seen_lower)
            message(FATAL_ERROR "Duplicate test suite '${_suite_name}' in ${MTS_WIN_MANIFEST}")
        endif()
        list(APPEND _mts_seen_lower "${_suite_lower}")
        list(APPEND MTS_MANIFEST_SUITES "${_suite_name}")
    endforeach()

    if(NOT MTS_MANIFEST_SUITES)
        message(FATAL_ERROR "Canonical Windows test manifest is empty: ${MTS_WIN_MANIFEST}")
    endif()

    # Verify 1:1 parity against mt/test/test_*.cpp on disk (reject missing or unregistered suites)
    file(GLOB _mts_disk_test_cpps CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/test_*.cpp")
    foreach(_disk_cpp IN LISTS _mts_disk_test_cpps)
        get_filename_component(_disk_stem "${_disk_cpp}" NAME_WE)
        string(TOLOWER "${_disk_stem}" _disk_stem_lower)
        if(NOT "${_disk_stem_lower}" IN_LIST _mts_seen_lower)
            message(FATAL_ERROR
                "Unregistered Windows test source '${_disk_stem}.cpp' in mt/test is not listed in ${MTS_WIN_MANIFEST}"
            )
        endif()
    endforeach()

    foreach(_suite IN LISTS MTS_MANIFEST_SUITES)
        if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_suite}.cpp")
            message(FATAL_ERROR
                "Manifest suite '${_suite}' in ${MTS_WIN_MANIFEST} is missing source file ${_suite}.cpp"
            )
        endif()
    endforeach()

    # Per-suite object & library dependency map matching mt/build.bat and .github/Scripts/build_isolated_test.ps1
    macro(mts_map_win_suite suite_name)
        cmake_parse_arguments(_SW "" "" "OBJS;LIBS;DEFS" ${ARGN})
        set(_MTS_SUITE_MAPPED_${suite_name} TRUE)
        set(_MTS_SUITE_OBJS_${suite_name} ${_SW_OBJS})
        if(_SW_LIBS)
            set(_MTS_SUITE_LIBS_${suite_name} ${_SW_LIBS})
        else()
            set(_MTS_SUITE_LIBS_${suite_name} kernel32 user32)
        endif()
        set(_MTS_SUITE_DEFS_${suite_name} ${_SW_DEFS})
    endmacro()

    # Core Hook Engine, INI Loader, MemDiag & Dual-Target Detection (3)
    mts_map_win_suite(test_hook
        OBJS mts_obj_trampoline mts_obj_config mts_obj_hook mts_obj_mem_diag mts_obj_topology mts_obj_target_detect mts_obj_probe
    )
    mts_map_win_suite(test_mem_diag
        OBJS mts_obj_hook mts_obj_mem_diag mts_mimalloc
        LIBS kernel32 user32 advapi32 bcrypt
    )
    mts_map_win_suite(test_target_detect
        OBJS mts_obj_trampoline mts_obj_config mts_obj_hook mts_obj_mem_diag mts_obj_topology mts_obj_target_detect mts_obj_probe
             mts_obj_v314_dispatch mts_obj_opt_v314_allocator mts_obj_opt_v314_fastmath mts_obj_opt_v314_distmatrix
             mts_obj_opt_v314_scheduler mts_obj_opt_v314_ai mts_obj_opt_v314_daily mts_obj_opt_v314_micro
             mts_obj_opt_v314_pops_trade mts_obj_opt_v314_render mts_mimalloc
        DEFS MTS_ENABLE_V314_MODULES
        LIBS kernel32 user32 advapi32 bcrypt
    )

    # Stellaris v4.6.2 "Corona Borealis" (9281) Optimization Suites (26)
    mts_map_win_suite(test_distmatrix        OBJS mts_obj_hook mts_obj_opt_distmatrix)
    mts_map_win_suite(test_allocator         OBJS mts_obj_hook mts_obj_opt_allocator mts_mimalloc LIBS kernel32 user32 advapi32 bcrypt)
    mts_map_win_suite(test_scheduler         OBJS mts_obj_hook mts_obj_topology mts_obj_opt_scheduler)
    mts_map_win_suite(test_ai                OBJS mts_obj_hook mts_obj_opt_ai)
    mts_map_win_suite(test_daily             OBJS mts_obj_hook mts_obj_opt_daily)
    mts_map_win_suite(test_micro             OBJS mts_obj_hook mts_obj_opt_micro)
    mts_map_win_suite(test_s4_daily          OBJS mts_obj_hook mts_obj_opt_s4_daily)
    mts_map_win_suite(test_s4_micro          OBJS mts_obj_hook mts_obj_opt_s4_micro)
    mts_map_win_suite(test_s4_ai             OBJS mts_obj_hook mts_obj_opt_s4_ai)
    mts_map_win_suite(test_s5_daily          OBJS mts_obj_hook mts_obj_opt_s5_daily)
    mts_map_win_suite(test_s6_render         OBJS mts_obj_hook mts_obj_opt_s6_render)
    mts_map_win_suite(test_s7m_species_ethic OBJS mts_obj_config mts_obj_hook mts_obj_opt_s7m_species_ethic)
    mts_map_win_suite(test_s7m_army          OBJS mts_obj_config mts_obj_hook mts_obj_opt_s7m_army)
    mts_map_win_suite(test_s7m_colony        OBJS mts_obj_config mts_obj_hook mts_obj_mem_diag mts_obj_topology mts_obj_opt_s7m_colony)
    mts_map_win_suite(test_s7m_border        OBJS mts_obj_config mts_obj_hook mts_obj_opt_s7m_border)
    mts_map_win_suite(test_s7_interior       OBJS mts_obj_config mts_obj_hook mts_obj_opt_s7_interior)
    mts_map_win_suite(test_s7_popmod         OBJS mts_obj_config mts_obj_hook mts_obj_opt_s7_popmod)
    mts_map_win_suite(test_s8a_popmod_lazy   OBJS mts_obj_config mts_obj_hook mts_obj_opt_s8a_popmod_lazy)
    mts_map_win_suite(test_s8b_fleet_serial  OBJS mts_obj_config mts_obj_hook mts_obj_opt_s8b_fleet_serial)
    mts_map_win_suite(test_s8c_pop_daily     OBJS mts_obj_config mts_obj_hook mts_obj_opt_s8c_pop_daily)
    mts_map_win_suite(test_s8d_storm_vis     OBJS mts_obj_config mts_obj_hook mts_obj_mem_diag mts_obj_topology mts_obj_opt_s8d_storm_vis)
    mts_map_win_suite(test_s9a_phase4_fleet  OBJS mts_obj_config mts_obj_hook mts_obj_opt_s9a_phase4_fleet)
    mts_map_win_suite(test_s9b_weapon_target OBJS mts_obj_config mts_obj_hook mts_obj_opt_s9b_weapon_target)
    mts_map_win_suite(test_s9c_ship_dmgmath  OBJS mts_obj_config mts_obj_hook mts_obj_opt_s9c_ship_dmgmath)
    mts_map_win_suite(test_s9d_sys3d_render  OBJS mts_obj_config mts_obj_hook mts_obj_opt_s9d_sys3d_render)
    mts_map_win_suite(test_s9_umbrella       OBJS mts_obj_config mts_obj_hook mts_obj_opt_s9_combat)

    # Stellaris v3.14.1592653 "Circinus" (b9c5) Optimization Suites (6)
    mts_map_win_suite(test_v314_alloc_math   OBJS mts_obj_hook mts_obj_opt_v314_allocator mts_obj_opt_v314_fastmath mts_mimalloc LIBS kernel32 user32 advapi32 bcrypt)
    mts_map_win_suite(test_v314_scheduler    OBJS mts_obj_hook mts_obj_topology mts_obj_opt_v314_scheduler)
    mts_map_win_suite(test_v314_graph_ai     OBJS mts_obj_hook mts_obj_opt_v314_distmatrix mts_obj_opt_v314_ai)
    mts_map_win_suite(test_v314_daily_micro  OBJS mts_obj_hook mts_obj_opt_v314_daily mts_obj_opt_v314_micro)
    mts_map_win_suite(test_v314_pops_trade   OBJS mts_obj_hook mts_obj_opt_v314_pops_trade)
    mts_map_win_suite(test_v314_render       OBJS mts_obj_hook mts_obj_opt_v314_render)

    set(_mts_registered_ctests "")
    foreach(_suite IN LISTS MTS_MANIFEST_SUITES)
        if(NOT _MTS_SUITE_MAPPED_${_suite})
            message(FATAL_ERROR
                "Suite '${_suite}' in ${MTS_WIN_MANIFEST} has no dependency rule in mt/test/CMakeLists.txt!"
            )
        endif()

        add_executable(${_suite} "${CMAKE_CURRENT_SOURCE_DIR}/${_suite}.cpp")
        target_link_libraries(${_suite} PRIVATE
            mts_win_cxx_opts
            ${_MTS_SUITE_OBJS_${_suite}}
            ${_MTS_SUITE_LIBS_${_suite}}
        )
        if(_MTS_SUITE_DEFS_${_suite})
            target_compile_definitions(${_suite} PRIVATE ${_MTS_SUITE_DEFS_${_suite}})
        endif()
        set_target_properties(${_suite} PROPERTIES
            OUTPUT_NAME "${_suite}"
            RUNTIME_OUTPUT_DIRECTORY "${MTS_TEST_BIN_DIR}"
        )

        # Dedicated hermetic per-suite working directory (pre-create build/w_scaffold for probe JSON/log tests;
        # enforce zero stellaris_mt.ini inside working directory)
        set(_suite_wd "${MTS_TEST_WD_ROOT}/${_suite}")
        file(MAKE_DIRECTORY "${_suite_wd}/build/w_scaffold")
        file(REMOVE
            "${_suite_wd}/stellaris_mt.ini"
            "${_suite_wd}/build/stellaris_mt.ini"
        )

        add_test(NAME "${_suite}" COMMAND "$<TARGET_FILE:${_suite}>")
        set_tests_properties("${_suite}" PROPERTIES
            WORKING_DIRECTORY "${_suite_wd}"
            TIMEOUT 120
        )
        list(APPEND _mts_registered_ctests "${_suite}")
    endforeach()

    list(LENGTH MTS_MANIFEST_SUITES _manifest_len)
    list(LENGTH _mts_registered_ctests _reg_len)
    if(NOT _manifest_len EQUAL _reg_len)
        message(FATAL_ERROR
            "Windows CTest registration mismatch: manifest has ${_manifest_len} suites, registered ${_reg_len}"
        )
    endif()

elseif(APPLE)
    find_package(Threads REQUIRED)

    file(GLOB _mts_all_mac_test_cpps CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/macos/*.cpp")
    file(GLOB _mts_mac_test_cpps CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/macos/test_mac_*.cpp")
    list(SORT _mts_mac_test_cpps)

    if(NOT _mts_mac_test_cpps)
        message(FATAL_ERROR "No macOS test suites found matching mt/test/macos/test_mac_*.cpp")
    endif()

    foreach(_any_mac_cpp IN LISTS _mts_all_mac_test_cpps)
        if(NOT "${_any_mac_cpp}" IN_LIST _mts_mac_test_cpps)
            message(FATAL_ERROR
                "Unregistered macOS test source '${_any_mac_cpp}' in mt/test/macos (must match test_mac_*.cpp)"
            )
        endif()
    endforeach()

    set(_mts_seen_mac_suites "")
    set(_mts_registered_mac_ctests "")
    foreach(_mac_cpp IN LISTS _mts_mac_test_cpps)
        if(NOT EXISTS "${_mac_cpp}")
            message(FATAL_ERROR "Missing macOS test source file: ${_mac_cpp}")
        endif()
        get_filename_component(_suite "${_mac_cpp}" NAME_WE)
        if("${_suite}" IN_LIST _mts_seen_mac_suites)
            message(FATAL_ERROR "Duplicate macOS test suite '${_suite}'")
        endif()
        list(APPEND _mts_seen_mac_suites "${_suite}")

        add_executable(${_suite} "${_mac_cpp}")
        target_link_options(${_suite} PRIVATE ${MTS_MACOS_COMMON_LINK_OPTIONS})
        target_link_libraries(${_suite} PRIVATE
            mts_mac_test_objs
            Threads::Threads
            ${MTS_MACOS_COMMON_LINK_LIBRARIES}
        )
        set_target_properties(${_suite} PROPERTIES
            OUTPUT_NAME "${_suite}"
            RUNTIME_OUTPUT_DIRECTORY "${MTS_TEST_BIN_DIR}"
        )

        set(_suite_wd "${MTS_TEST_WD_ROOT}/${_suite}")
        file(MAKE_DIRECTORY "${_suite_wd}")
        file(REMOVE "${_suite_wd}/stellaris_mt.ini")

        add_test(NAME "${_suite}" COMMAND "$<TARGET_FILE:${_suite}>")
        set_tests_properties("${_suite}" PROPERTIES
            WORKING_DIRECTORY "${_suite_wd}"
            TIMEOUT 120
        )
        list(APPEND _mts_registered_mac_ctests "${_suite}")
    endforeach()

    list(LENGTH _mts_all_mac_test_cpps _all_mac_len)
    list(LENGTH _mts_registered_mac_ctests _reg_mac_len)
    if(NOT _all_mac_len EQUAL _reg_mac_len)
        message(FATAL_ERROR
            "macOS CTest registration mismatch: found ${_all_mac_len} sources, registered ${_reg_mac_len}"
        )
    endif()
endif()
