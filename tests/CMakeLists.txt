# SPDX-License-Identifier: GPL-3.0-or-later
add_executable(dnsp_test_c local.c)
target_compile_features(dnsp_test_c PRIVATE c_std_11)
target_link_libraries(dnsp_test_c PRIVATE dnsp)
add_test(NAME dnsp.c COMMAND dnsp_test_c)

add_executable(dnsp_test_auth auth.c)
target_compile_features(dnsp_test_auth PRIVATE c_std_11)
target_link_libraries(dnsp_test_auth PRIVATE dnsp PkgConfig::KRB5)
add_test(NAME dnsp.auth COMMAND dnsp_test_auth)

add_executable(dnsp_test_local local.cpp)
target_compile_features(dnsp_test_local PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_local PRIVATE dnsp)
add_test(NAME dnsp.local COMMAND dnsp_test_local)

add_executable(dnsp_test_live live.cpp)
target_compile_features(dnsp_test_live PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_live PRIVATE dnsp)
# Deliberately not registered with CTest. Run manually with server + ccache.
# Adding --write creates/removes only test-owned, uniquely named zones.
