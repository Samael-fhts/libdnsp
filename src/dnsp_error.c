/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

bool dnsp_error_begin(dnsp_error *error)
{
    if (error == NULL) {
        return false;
    }

    memset(error, 0, sizeof(*error));
    return true;
}

void dnsp_error_set(dnsp_error *error, dnsp_status code,
                    dnsp_error_source source, uint32_t native_code,
                    const char *format, ...)
{
    va_list ap;

    if (error == NULL) {
        return;
    }

    memset(error, 0, sizeof(*error));
    error->code = code;
    error->source = source;
    error->native_code = native_code;

    va_start(ap, format);
    vsnprintf(error->message, sizeof(error->message), format, ap);
    va_end(ap);
}

const char *dnsp_status_name(dnsp_status status)
{
    switch (status) {
#define STATUS(name) case name: return #name
    STATUS(DNSP_OK);
    STATUS(DNSP_ERROR_INVALID_ARGUMENT);
    STATUS(DNSP_ERROR_NO_MEMORY);
    STATUS(DNSP_ERROR_AUTHENTICATION);
    STATUS(DNSP_ERROR_CREDENTIALS_EXPIRED);
    STATUS(DNSP_ERROR_ACCESS_DENIED);
    STATUS(DNSP_ERROR_ZONE_NOT_FOUND);
    STATUS(DNSP_ERROR_NODE_NOT_FOUND);
    STATUS(DNSP_ERROR_RECORD_NOT_FOUND);
    STATUS(DNSP_ERROR_ALREADY_EXISTS);
    STATUS(DNSP_ERROR_UNAVAILABLE);
    STATUS(DNSP_ERROR_TIMEOUT);
    STATUS(DNSP_ERROR_CONNECTION_LOST);
    STATUS(DNSP_ERROR_NOT_SUPPORTED);
    STATUS(DNSP_ERROR_INVALID_RESPONSE);
    STATUS(DNSP_ERROR_SERVER);
    STATUS(DNSP_ERROR_PARTIAL_SUCCESS);
    STATUS(DNSP_ERROR_OUTCOME_UNKNOWN);
    STATUS(DNSP_ERROR_INTERNAL);
    STATUS(DNSP_ERROR_SESSION_EXPIRED);
#undef STATUS
    default:
        return "DNSP_ERROR_UNKNOWN";
    }
}



/* Do not use Samba's shared fallback buffers for unknown native statuses. */
#define STATUS_ENTRY(native, status) {native, status, #native}

static const struct {
    NTSTATUS native;
    dnsp_status code;
    const char *name;
} ntstatus_map[] = {
    STATUS_ENTRY(NT_STATUS_IO_TIMEOUT, DNSP_ERROR_TIMEOUT),
    STATUS_ENTRY(NT_STATUS_NO_MEMORY, DNSP_ERROR_NO_MEMORY),
    STATUS_ENTRY(NT_STATUS_ACCESS_DENIED, DNSP_ERROR_ACCESS_DENIED),
    STATUS_ENTRY(NT_STATUS_LOGON_FAILURE, DNSP_ERROR_AUTHENTICATION),
    STATUS_ENTRY(NT_STATUS_NO_LOGON_SERVERS, DNSP_ERROR_AUTHENTICATION),
    STATUS_ENTRY(NT_STATUS_NETWORK_SESSION_EXPIRED, DNSP_ERROR_SESSION_EXPIRED),
    STATUS_ENTRY(NT_STATUS_INVALID_NETWORK_RESPONSE, DNSP_ERROR_INVALID_RESPONSE),
    STATUS_ENTRY(NT_STATUS_RPC_PROTOCOL_ERROR, DNSP_ERROR_INVALID_RESPONSE),
    STATUS_ENTRY(NT_STATUS_CONNECTION_DISCONNECTED, DNSP_ERROR_CONNECTION_LOST),
    STATUS_ENTRY(NT_STATUS_CONNECTION_RESET, DNSP_ERROR_CONNECTION_LOST),
    STATUS_ENTRY(NT_STATUS_UNSUCCESSFUL, DNSP_ERROR_UNAVAILABLE),
};

static const struct {
    WERROR native;
    dnsp_status code;
    const char *name;
} werror_map[] = {
    STATUS_ENTRY(WERR_ACCESS_DENIED, DNSP_ERROR_ACCESS_DENIED),
    STATUS_ENTRY(WERR_NOT_ENOUGH_MEMORY, DNSP_ERROR_NO_MEMORY),
    STATUS_ENTRY(WERR_DNS_ERROR_ZONE_DOES_NOT_EXIST, DNSP_ERROR_ZONE_NOT_FOUND),
    STATUS_ENTRY(WERR_DNS_ERROR_NAME_DOES_NOT_EXIST, DNSP_ERROR_NODE_NOT_FOUND),
    STATUS_ENTRY(WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST, DNSP_ERROR_RECORD_NOT_FOUND),
    STATUS_ENTRY(WERR_DNS_ERROR_RECORD_ALREADY_EXISTS, DNSP_ERROR_ALREADY_EXISTS),
    STATUS_ENTRY(WERR_DNS_ERROR_ZONE_ALREADY_EXISTS, DNSP_ERROR_ALREADY_EXISTS),
    STATUS_ENTRY(WERR_CALL_NOT_IMPLEMENTED, DNSP_ERROR_NOT_SUPPORTED),
    STATUS_ENTRY(WERR_INVALID_PARAMETER, DNSP_ERROR_INVALID_ARGUMENT),
};

#undef STATUS_ENTRY

static void native_error(dnsp_error *error, dnsp_status code, dnsp_error_source source,
                         uint32_t native, const char *name)
{
    const char *prefix = source == DNSP_ERROR_SOURCE_NTSTATUS ? "RPC" : "DNS server";

    if (name) {
        dnsp_error_set(error, code, source, native, "%s: %s (0x%08" PRIX32 ")", prefix, name, native);
    } else {
        const char *kind = source == DNSP_ERROR_SOURCE_NTSTATUS ? "NTSTATUS" : "WERROR";
        dnsp_error_set(error, code, source, native, "%s: %s 0x%08" PRIX32, prefix, kind, native);
    }
}

bool dnsp_rpc_status(NTSTATUS status, WERROR result, bool write, dnsp_error *error)
{
    dnsp_status code;
    const char *name = NULL;

    if (!NT_STATUS_IS_OK(status)) {
        code = DNSP_ERROR_UNAVAILABLE;
        for (size_t i = 0; i < sizeof(ntstatus_map) / sizeof(ntstatus_map[0]); ++i) {
            if (NT_STATUS_EQUAL(status, ntstatus_map[i].native)) {
                code = ntstatus_map[i].code;
                name = ntstatus_map[i].name;
                break;
            }
        }
        if (write) {
            code = DNSP_ERROR_OUTCOME_UNKNOWN;
        }

        native_error(error, code, DNSP_ERROR_SOURCE_NTSTATUS, NT_STATUS_V(status), name);
        return false;
    }
    if (W_ERROR_IS_OK(result)) {
        return true;
    }

    code = DNSP_ERROR_SERVER;
    for (size_t i = 0; i < sizeof(werror_map) / sizeof(werror_map[0]); ++i) {
        if (W_ERROR_EQUAL(result, werror_map[i].native)) {
            code = werror_map[i].code;
            name = werror_map[i].name;
            break;
        }
    }

    native_error(error, code, DNSP_ERROR_SOURCE_WERROR, W_ERROR_V(result), name);
    return false;
}



void dnsp_step_capture(dnsp_step_result *step, const dnsp_error *error)
{
    step->error = *error;
    step->state = error->code == DNSP_OK ? DNSP_STEP_SUCCEEDED :
        error->code == DNSP_ERROR_OUTCOME_UNKNOWN ? DNSP_STEP_OUTCOME_UNKNOWN : DNSP_STEP_FAILED;
}

void dnsp_compound_finish(dnsp_error *error, const dnsp_step_result *first,
                          const dnsp_step_result *second)
{
    if (first->state == DNSP_STEP_OUTCOME_UNKNOWN || second->state == DNSP_STEP_OUTCOME_UNKNOWN) {
        error->code = DNSP_ERROR_OUTCOME_UNKNOWN;
    } else if (first->state == DNSP_STEP_SUCCEEDED && second->state == DNSP_STEP_FAILED) {
        error->code = DNSP_ERROR_PARTIAL_SUCCESS;
    }
}
