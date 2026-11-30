# SPDX-License-Identifier: GPL-3.0-or-later
add_executable(dnsp_test_c local.c)
target_compile_features(dnsp_test_c PRIVATE c_std_11)
target_link_libraries(dnsp_test_c PRIVATE dnsp)
add_test(NAME dnsp.c COMMAND dnsp_test_c)

add_executable(dnsp_test_auth auth.c)
target_compile_features(dnsp_test_auth PRIVATE c_std_11)
target_link_libraries(dnsp_test_auth PRIVATE dnsp PkgConfig::KRB5)
add_test(NAME dnsp.auth COMMAND dnsp_test_auth)

# Compile the private mapper directly without exporting internal API symbols.
add_executable(dnsp_test_error error.c "${PROJECT_SOURCE_DIR}/src/dnsp_error.c")
target_compile_features(dnsp_test_error PRIVATE c_std_11)
target_include_directories(dnsp_test_error PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/generated"
)
target_link_libraries(dnsp_test_error PRIVATE PkgConfig::SAMBA "${DNSP_SAMBA_ERRORS_LIBRARY}")
add_test(NAME dnsp.error COMMAND dnsp_test_error)

add_executable(dnsp_test_local local.cpp)
target_compile_features(dnsp_test_local PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_local PRIVATE dnsp)
add_test(NAME dnsp.local COMMAND dnsp_test_local)

add_executable(dnsp_test_live live.cpp)
target_compile_features(dnsp_test_live PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_live PRIVATE dnsp)
# Deliberately not registered with CTest. Run manually with server + ccache.
# Adding --write creates/removes only test-owned, uniquely named zones.
