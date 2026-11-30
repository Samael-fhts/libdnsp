/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_ERROR_H
#define LIBDNSP_ERROR_H

#include <stdint.h>

/**
 * @file
 * Draft status and diagnostic types. Functions and their common error/output
 * contract are declared in <libdnsp/dnsp.h>. Neither API nor ABI is stable.
 */



/* Fixed-width code fields do not depend on a compiler's enum size.
 * These are library codes, not aliases for NTSTATUS or WERROR.
 */
typedef uint32_t dnsp_status;
enum {
    DNSP_OK = 0,
    DNSP_ERROR_INVALID_ARGUMENT = 1,
    DNSP_ERROR_NO_MEMORY = 2,
    DNSP_ERROR_AUTHENTICATION = 3,
    DNSP_ERROR_CREDENTIALS_EXPIRED = 4,
    DNSP_ERROR_ACCESS_DENIED = 5,
    DNSP_ERROR_ZONE_NOT_FOUND = 6,
    DNSP_ERROR_NODE_NOT_FOUND = 7,
    DNSP_ERROR_RECORD_NOT_FOUND = 8,
    DNSP_ERROR_ALREADY_EXISTS = 9,
    DNSP_ERROR_UNAVAILABLE = 10,
    DNSP_ERROR_TIMEOUT = 11,
    DNSP_ERROR_CONNECTION_LOST = 12,
    DNSP_ERROR_NOT_SUPPORTED = 13,
    DNSP_ERROR_INVALID_RESPONSE = 14,
    DNSP_ERROR_SERVER = 15,
    DNSP_ERROR_PARTIAL_SUCCESS = 16,
    DNSP_ERROR_OUTCOME_UNKNOWN = 17,
    DNSP_ERROR_INTERNAL = 18,
    /* Session expired; credentials may still be valid for reauthentication. */
    DNSP_ERROR_SESSION_EXPIRED = 19
};

typedef uint32_t dnsp_error_source;
enum {
    DNSP_ERROR_SOURCE_NONE = 0,
    DNSP_ERROR_SOURCE_NTSTATUS = 1,
    DNSP_ERROR_SOURCE_WERROR = 2,
    DNSP_ERROR_SOURCE_SYSTEM = 3,
    DNSP_ERROR_SOURCE_KRB5 = 4
};

#define DNSP_ERROR_MESSAGE_CAPACITY 512

/** Required output of every fallible call; holds its status and diagnostics.
 * Each call overwrites the complete value, including clearing it on success.
 * Contains no borrowed pointers and needs no free. See dnsp.h for the contract.
 */
typedef struct dnsp_error {
    dnsp_status code;

    /* NONE: library validation/no native code; NTSTATUS: Samba/RPC status;
     * WERROR: DNS operation status; SYSTEM: an actual errno value;
     * KRB5: a Kerberos error (signed 32-bit code stored as its uint32_t bits).
     * native_code is the original code in that source's numbering system,
     * for diagnostics only, not a replacement for the library's code field.
     */
    dnsp_error_source source;
    uint32_t native_code;

    /* Always NUL-terminated; may be truncated. Never parse to obtain a code. */
    char message[DNSP_ERROR_MESSAGE_CAPACITY];
} dnsp_error;



typedef uint32_t dnsp_step_state;
/* These values describe a step's STATE, not which action the step performs.
 * The enclosing result member names identify the actions: e.g. address/ptr,
 * add_new/delete_old, or create/configure_updates (see types.h).
 */
enum {
    /* No write was attempted: e.g. validation or an earlier step failed. */
    DNSP_STEP_NOT_STARTED = 0,
    /* A successful server response confirmed this step completed. */
    DNSP_STEP_SUCCEEDED = 1,
    /* A definite failure was observed; consult dnsp_step_result.error. */
    DNSP_STEP_FAILED = 2,
    /* A write may have reached the server, but no conclusive reply arrived. */
    DNSP_STEP_OUTCOME_UNKNOWN = 3
};

/** A single step's outcome, with independent, pointer-free diagnostics.
 * FAILED is not a general promise of rollback of server-side side effects.
 */
typedef struct dnsp_step_result {
    dnsp_step_state state;
    dnsp_error error;
} dnsp_step_result;

#endif /* LIBDNSP_ERROR_H */
