# SPDX-License-Identifier: GPL-3.0-or-later
# Script-mode entry point; no Samba development libraries are needed here.
foreach(required PIDL_EXECUTABLE DNSP_IDL_DIR DNSP_OUTPUT_DIR DNSP_STAGE_DIR)
    if(NOT DEFINED ${required} OR "${${required}}" STREQUAL "")
        message(FATAL_ERROR "Missing ${required}")
    endif()
endforeach()

if(NOT EXISTS "${PIDL_EXECUTABLE}")
    message(FATAL_ERROR "PIDL executable does not exist: ${PIDL_EXECUTABLE}")
endif()

file(MAKE_DIRECTORY "${DNSP_STAGE_DIR}/gen_ndr")

foreach(interface dnsp dnsserver)
    set(arguments --header --ndr-parser)
    if(interface STREQUAL "dnsserver")
        list(APPEND arguments --client)
    endif()

    execute_process(
        COMMAND "${PIDL_EXECUTABLE}" ${arguments}
            --outputdir=gen_ndr
            "--includedir=${DNSP_IDL_DIR}"
            -- "${DNSP_IDL_DIR}/${interface}.idl"
        WORKING_DIRECTORY "${DNSP_STAGE_DIR}"
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE errors
    )
    if(NOT result EQUAL 0)
        message(FATAL_ERROR
            "PIDL failed for ${interface} from ${DNSP_IDL_DIR}.\n"
            "Generator: ${PIDL_EXECUTABLE}. Use a PIDL supporting this IDL and its matching Perl modules.\n"
            "The 4.22 snapshot requires headerhelper support; older PIDL cannot parse it.\n"
            "Set PIDL_EXECUTABLE explicitly; DNSP_IDL_VARIANT is an override for compatibility checks.\n"
            "${output}${errors}"
        )
    endif()
    if(NOT "${errors}" STREQUAL "")
        message(STATUS "${errors}")
    endif()
endforeach()

set(generated_files
    dnsp.h
    ndr_dnsp.h
    ndr_dnsp.c
    dnsserver.h
    ndr_dnsserver.h
    ndr_dnsserver.c
    ndr_dnsserver_c.h
    ndr_dnsserver_c.c
)

file(MAKE_DIRECTORY "${DNSP_OUTPUT_DIR}")
foreach(name IN LISTS generated_files)
    file(READ "${DNSP_STAGE_DIR}/gen_ndr/${name}" content)

    # Adapt only include paths from the Samba source tree to the installed SDK.
    foreach(header dnsp.h dnsserver.h ndr_dnsp.h ndr_dnsserver.h ndr_dnsserver_c.h)
        string(REPLACE "#include \"gen_ndr/${header}\""
            "#include <gen_ndr/${header}>" content "${content}")
    endforeach()
    foreach(interface dnsp dnsserver)
        string(REPLACE "#include \"../librpc/ndr/ndr_${interface}.h\""
            "#include <samba/ndr/ndr_${interface}.h>" content "${content}")
    endforeach()
    foreach(header time.h data_blob.h)
        string(REPLACE "#include \"lib/util/${header}\""
            "#include <util/${header}>" content "${content}")
    endforeach()

    # Different PIDL releases emit different C types for the same NDR flags.
    # Use the SDK's type; local handwritten helpers use the same SDK adapter.
    if(DEFINED DNSP_NDR_FLAGS_TYPE)
        if(NOT DNSP_NDR_FLAGS_TYPE STREQUAL "int" AND
                NOT DNSP_NDR_FLAGS_TYPE STREQUAL "ndr_flags_type")
            message(FATAL_ERROR "Invalid DNSP_NDR_FLAGS_TYPE: ${DNSP_NDR_FLAGS_TYPE}")
        endif()
        string(REGEX REPLACE "(int|ndr_flags_type) ndr_flags([,;)])"
            "${DNSP_NDR_FLAGS_TYPE} ndr_flags\\2" content "${content}")
    endif()

    file(WRITE "${DNSP_OUTPUT_DIR}/${name}" "${content}")
endforeach()

message(STATUS "Updated eight generated files in ${DNSP_OUTPUT_DIR}")
