/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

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



bool dnsp_rpc_status(NTSTATUS status, WERROR result, bool write, dnsp_error *error)
{
    dnsp_status code;

    if (!NT_STATUS_IS_OK(status)) {
        code = DNSP_ERROR_UNAVAILABLE;
        if (write) {
            code = DNSP_ERROR_OUTCOME_UNKNOWN;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_IO_TIMEOUT)) {
            code = DNSP_ERROR_TIMEOUT;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_NO_MEMORY)) {
            code = DNSP_ERROR_NO_MEMORY;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_ACCESS_DENIED)) {
            code = DNSP_ERROR_ACCESS_DENIED;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_LOGON_FAILURE) ||
                   NT_STATUS_EQUAL(status, NT_STATUS_NO_LOGON_SERVERS)) {
            code = DNSP_ERROR_AUTHENTICATION;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_NETWORK_SESSION_EXPIRED)) {
            code = DNSP_ERROR_SESSION_EXPIRED;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_INVALID_NETWORK_RESPONSE) ||
                   NT_STATUS_EQUAL(status, NT_STATUS_RPC_PROTOCOL_ERROR)) {
            code = DNSP_ERROR_INVALID_RESPONSE;
        } else if (NT_STATUS_EQUAL(status, NT_STATUS_CONNECTION_DISCONNECTED) ||
                   NT_STATUS_EQUAL(status, NT_STATUS_CONNECTION_RESET)) {
            code = DNSP_ERROR_CONNECTION_LOST;
        }

        dnsp_error_set(error, code, DNSP_ERROR_SOURCE_NTSTATUS, NT_STATUS_V(status),
                       "RPC: %s", nt_errstr(status));
        return false;
    }

    if (W_ERROR_IS_OK(result)) {
        return true;
    }

    code = DNSP_ERROR_SERVER;
    if (W_ERROR_EQUAL(result, WERR_ACCESS_DENIED)) {
        code = DNSP_ERROR_ACCESS_DENIED;
    } else if (W_ERROR_EQUAL(result, WERR_NOT_ENOUGH_MEMORY)) {
        code = DNSP_ERROR_NO_MEMORY;
    } else if (W_ERROR_EQUAL(result, WERR_DNS_ERROR_ZONE_DOES_NOT_EXIST)) {
        code = DNSP_ERROR_ZONE_NOT_FOUND;
    } else if (W_ERROR_EQUAL(result, WERR_DNS_ERROR_NAME_DOES_NOT_EXIST)) {
        code = DNSP_ERROR_NODE_NOT_FOUND;
    } else if (W_ERROR_EQUAL(result, WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST)) {
        code = DNSP_ERROR_RECORD_NOT_FOUND;
    } else if (W_ERROR_EQUAL(result, WERR_DNS_ERROR_RECORD_ALREADY_EXISTS) ||
               W_ERROR_EQUAL(result, WERR_DNS_ERROR_ZONE_ALREADY_EXISTS)) {
        code = DNSP_ERROR_ALREADY_EXISTS;
    } else if (W_ERROR_EQUAL(result, WERR_CALL_NOT_IMPLEMENTED)) {
        code = DNSP_ERROR_NOT_SUPPORTED;
    } else if (W_ERROR_EQUAL(result, WERR_INVALID_PARAMETER)) {
        code = DNSP_ERROR_INVALID_ARGUMENT;
    }

    dnsp_error_set(error, code, DNSP_ERROR_SOURCE_WERROR, W_ERROR_V(result),
                   "DNS server: %s", win_errstr(result));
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
