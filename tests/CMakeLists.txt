# SPDX-License-Identifier: GPL-3.0-or-later
find_package(Threads REQUIRED)

add_executable(dnsp_test_c local.c)
target_compile_features(dnsp_test_c PRIVATE c_std_11)
target_link_libraries(dnsp_test_c PRIVATE dnsp)
add_test(NAME dnsp.consumer.c COMMAND dnsp_test_c)

add_executable(dnsp_test_auth auth.c)
target_compile_features(dnsp_test_auth PRIVATE c_std_11)
target_link_libraries(dnsp_test_auth PRIVATE dnsp PkgConfig::KRB5)
foreach(case IN ITEMS missing empty expired future)
    add_test(NAME dnsp.auth.${case} COMMAND dnsp_test_auth ${case})
    set_tests_properties(dnsp.auth.${case} PROPERTIES LABELS "local;auth" TIMEOUT 20)
endforeach()

# Exercise client preparation with the real Samba setters, stopping before RPC.
add_executable(dnsp_test_client client.c
    "${PROJECT_SOURCE_DIR}/src/dnsp_client.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_error.c"
)
target_compile_features(dnsp_test_client PRIVATE c_std_11)
target_include_directories(dnsp_test_client PRIVATE
    "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}" "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp_test_client PRIVATE PkgConfig::SAMBA PkgConfig::KRB5
    "${DNSP_SAMBA_ERRORS_LIBRARY}" Threads::Threads)
target_link_options(dnsp_test_client PRIVATE
    "LINKER:--wrap=dcerpc_parse_binding"
    "LINKER:--wrap=cli_credentials_set_username"
    "LINKER:--wrap=cli_credentials_set_domain"
    "LINKER:--wrap=cli_credentials_set_ccache"
    "LINKER:--wrap=krb5_init_context"
    "LINKER:--wrap=krb5_cc_next_cred"
    "LINKER:--wrap=krb5_cc_close"
    "LINKER:--wrap=krb5_cc_end_seq_get")
add_dependencies(dnsp_test_client generate-ndr)
foreach(case IN ITEMS ntlm_username ntlm_domain ntlm_valid config_isolation config_missing
        config_invalid config_unreadable cache_errors)
    add_test(NAME dnsp.client.${case} COMMAND dnsp_test_client ${case})
    set_tests_properties(dnsp.client.${case} PROPERTIES LABELS "local;unit;auth" TIMEOUT 20)
endforeach()
set_tests_properties(dnsp.client.config_unreadable PROPERTIES SKIP_RETURN_CODE 77)

# Compile the private mapper directly without exporting internal API symbols.
add_executable(dnsp_test_error error.c "${PROJECT_SOURCE_DIR}/src/dnsp_error.c")
target_compile_features(dnsp_test_error PRIVATE c_std_11)
target_include_directories(dnsp_test_error PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp_test_error PRIVATE PkgConfig::SAMBA "${DNSP_SAMBA_ERRORS_LIBRARY}" Threads::Threads)
foreach(case IN ITEMS session_expiration rpc_statuses server_statuses compound_states message_bounds
        diagnostics diagnostic_threads)
    add_test(NAME dnsp.error.${case} COMMAND dnsp_test_error ${case})
    set_tests_properties(dnsp.error.${case} PROPERTIES LABELS "local;unit" TIMEOUT 20)
endforeach()

# Exercise real implementation code with deterministic RPC replies, not a DC.
add_executable(dnsp_test_internal internal.c
    "${PROJECT_SOURCE_DIR}/src/dnsp_name.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_record_convert.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_record.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_result.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_zone.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_node.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_error.c"
)
target_compile_features(dnsp_test_internal PRIVATE c_std_11)
target_include_directories(dnsp_test_internal PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp_test_internal PRIVATE PkgConfig::SAMBA "${DNSP_SAMBA_ERRORS_LIBRARY}")
target_link_options(dnsp_test_internal PRIVATE
    "LINKER:--wrap=talloc_named_const" "LINKER:--wrap=_talloc_zero"
    "LINKER:--wrap=_talloc_zero_array" "LINKER:--wrap=talloc_strdup"
    "LINKER:--wrap=talloc_strndup" "LINKER:--wrap=talloc_asprintf")
foreach(case IN ITEMS names_normalization names_owners names_locales names_reverse conversions_encode
        conversions_decode malformed_rpc allocation_stability allocation_failures result_lifetime malformed_lists
        empty_results node_counts node_count_failure node_count_types node_count_replies
        comparison_local zone_delete_types zone_properties zone_empty_properties zone_address_families
        zone_property_policies zone_malformed_properties zone_allocation_failures
        record_metadata record_metadata_failures record_metadata_writes
        unsupported_writes compound_stop compound_partial compound_owner_names node_owner_names)
    add_test(NAME dnsp.internal.${case} COMMAND dnsp_test_internal ${case})
    set_tests_properties(dnsp.internal.${case} PROPERTIES LABELS "local;unit" TIMEOUT 20)
endforeach()

# Decode frozen output from installed Samba, using the production NDR sources.
# No Python bindings or fixture generation are needed during configure/build/test.
add_executable(dnsp_test_ndr ndr.c
    "${PROJECT_SOURCE_DIR}/src/dnsp_name.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_record_convert.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_record.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_result.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_zone.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_error.c"
    "${DNSP_NDR_HELPERS_DIR}/ndr_dnsserver.c"
    "${DNSP_GENERATED_DIR}/gen_ndr/ndr_dnsp.c"
    "${DNSP_GENERATED_DIR}/gen_ndr/ndr_dnsserver.c"
)
target_compile_features(dnsp_test_ndr PRIVATE c_std_11)
target_include_directories(dnsp_test_ndr PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}"
    "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp_test_ndr PRIVATE PkgConfig::SAMBA "${DNSP_SAMBA_ERRORS_LIBRARY}")
add_dependencies(dnsp_test_ndr generate-ndr)

set(ndr_fixture_dir "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/ndr")
foreach(case IN ITEMS record_a record_aaaa record_cname record_ptr record_mx
        record_srv record_txt record_ns record_soa record_txt_long array_empty
        array_empty_node array_single array_multiple_records array_children)
    add_test(NAME dnsp.ndr.${case}
        COMMAND dnsp_test_ndr "${case}" "${ndr_fixture_dir}/${case}.bin")
    set_tests_properties(dnsp.ndr.${case} PROPERTIES LABELS "local;unit;ndr" TIMEOUT 20)
endforeach()
add_test(NAME dnsp.ndr.truncated_record
    COMMAND dnsp_test_ndr truncated_record "${ndr_fixture_dir}/record_a.bin")
add_test(NAME dnsp.ndr.truncated_array
    COMMAND dnsp_test_ndr truncated_array "${ndr_fixture_dir}/array_single.bin")
add_test(NAME dnsp.ndr.trailing_record
    COMMAND dnsp_test_ndr trailing_record "${ndr_fixture_dir}/record_a.bin")
set_tests_properties(dnsp.ndr.truncated_record dnsp.ndr.truncated_array dnsp.ndr.trailing_record
    PROPERTIES LABELS "local;unit;ndr" TIMEOUT 20)
add_test(NAME dnsp.ndr.record_metadata
    COMMAND dnsp_test_ndr record_metadata "${ndr_fixture_dir}/record_a.bin")
set_tests_properties(dnsp.ndr.record_metadata PROPERTIES LABELS "local;unit;ndr" TIMEOUT 20)
foreach(case IN ITEMS record_dname_unsupported record_unknown_type)
    add_test(NAME dnsp.ndr.${case}
        COMMAND dnsp_test_ndr "${case}" "${ndr_fixture_dir}/record_cname.bin")
    set_tests_properties(dnsp.ndr.${case} PROPERTIES LABELS "local;unit;ndr" TIMEOUT 20)
endforeach()

# Real event-loop waiting, with generated send/recv replaced by local replies.
add_executable(dnsp_tevent_baseline tevent_baseline.c)
target_link_libraries(dnsp_tevent_baseline PRIVATE PkgConfig::SAMBA)

add_executable(dnsp_test_rpc rpc.c
    "${PROJECT_SOURCE_DIR}/src/dnsp_name.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_rpc.c"
    "${PROJECT_SOURCE_DIR}/src/dnsp_error.c"
)
target_compile_features(dnsp_test_rpc PRIVATE c_std_11)
target_include_directories(dnsp_test_rpc PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
    "${DNSP_GENERATED_DIR}"
)
target_link_libraries(dnsp_test_rpc PRIVATE PkgConfig::SAMBA
    "${DNSP_SAMBA_ERRORS_LIBRARY}" "${DNSP_TEVENT_UTIL_LIBRARY}")
target_link_options(dnsp_test_rpc PRIVATE
    "LINKER:--wrap=tevent_req_poll" "LINKER:--wrap=tevent_req_set_endtime")

foreach(target IN ITEMS dnsp_test_error dnsp_test_internal dnsp_test_rpc)
    add_dependencies(${target} generate-ndr)
endforeach()

# Link-time wrapping needs object-file symbol boundaries. Distribution LTO
# flags can otherwise discard wrappers before ld rewrites the references.
# Keep LTO enabled for the shared library and the public consumer tests.
foreach(target IN ITEMS dnsp_test_internal dnsp_test_rpc dnsp_test_client)
    target_compile_options(${target} PRIVATE -fno-lto)
    target_link_options(${target} PRIVATE -fno-lto)
endforeach()

foreach(case IN ITEMS success read_timeout write_timeout send_failure loop_failure
        timer_failure server_denial missing_zone owner_names)
    add_test(NAME dnsp.rpc.${case} COMMAND dnsp_test_rpc ${case})
    set_tests_properties(dnsp.rpc.${case} PROPERTIES LABELS "local;unit;rpc" TIMEOUT 20)
endforeach()

add_executable(dnsp_test_local local.cpp)
target_compile_features(dnsp_test_local PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_local PRIVATE dnsp)
foreach(case IN ITEMS null_contract deep_copy self_assignment failed_set record_types
        view_equality view_invalid txt_validation status_reset)
    add_test(NAME dnsp.record.${case} COMMAND dnsp_test_local ${case})
    set_tests_properties(dnsp.record.${case} PROPERTIES LABELS "local;consumer" TIMEOUT 20)
endforeach()
foreach(case IN ITEMS names zone_info zone_properties address_lists node_info record_metadata)
    add_test(NAME dnsp.compare.${case} COMMAND dnsp_test_local ${case})
    set_tests_properties(dnsp.compare.${case} PROPERTIES LABELS "local;consumer" TIMEOUT 20)
endforeach()
set_tests_properties(dnsp.consumer.c PROPERTIES LABELS "local;consumer" TIMEOUT 20)

add_test(NAME dnsp.consumer.installed
    COMMAND "${CMAKE_COMMAND}"
        "-DDNSP_BUILD_DIR=${PROJECT_BINARY_DIR}"
        "-DDNSP_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
        "-DDNSP_CONFIG=$<CONFIG>"
        "-DDNSP_C_COMPILER=${CMAKE_C_COMPILER}"
        "-DDNSP_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
        "-DDNSP_C_FLAGS=${CMAKE_C_FLAGS}"
        "-DDNSP_CXX_FLAGS=${CMAKE_CXX_FLAGS}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/installed.cmake"
)
set_tests_properties(dnsp.consumer.installed PROPERTIES LABELS "local;consumer;installed" TIMEOUT 120)

add_executable(dnsp_test_live live.cpp)
target_compile_features(dnsp_test_live PRIVATE cxx_std_17)
target_link_libraries(dnsp_test_live PRIVATE dnsp)
# Deliberately not registered with CTest. Run manually with server + ccache.
# Adding --write creates/removes only test-owned, uniquely named zones.
