# SPDX-License-Identifier: GPL-3.0-or-later
# Build a separate project against installed files, never against dnsp's
# source-tree include directories or private Samba targets.
set(prefix "${DNSP_BUILD_DIR}/consumer-prefix")
set(consumer_build "${DNSP_BUILD_DIR}/consumer-build")
set(config_args)
set(test_config_args)
if(NOT "${DNSP_CONFIG}" STREQUAL "")
    list(APPEND config_args --config "${DNSP_CONFIG}")
    list(APPEND test_config_args --build-config "${DNSP_CONFIG}")
endif()

function(run)
    execute_process(COMMAND ${ARGV} RESULT_VARIABLE status)
    if(NOT status EQUAL 0)
        message(FATAL_ERROR "Installed consumer command failed (${status}): ${ARGV}")
    endif()
endfunction()

run("${CMAKE_COMMAND}" --install "${DNSP_BUILD_DIR}" --prefix "${prefix}" ${config_args})
run("${CMAKE_COMMAND}" -S "${DNSP_SOURCE_DIR}/tests/consumer" -B "${consumer_build}"
    "-DCMAKE_PREFIX_PATH=${prefix}"
    "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF"
    "-DCMAKE_C_COMPILER=${DNSP_C_COMPILER}"
    "-DCMAKE_CXX_COMPILER=${DNSP_CXX_COMPILER}"
    "-DCMAKE_C_FLAGS=${DNSP_C_FLAGS}"
    "-DCMAKE_CXX_FLAGS=${DNSP_CXX_FLAGS}")
run("${CMAKE_COMMAND}" --build "${consumer_build}" ${config_args})
run("${CMAKE_CTEST_COMMAND}" --test-dir "${consumer_build}"
    ${test_config_args} --output-on-failure)
