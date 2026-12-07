/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_ERROR_H
#define LIBDNSP_ERROR_H

#include <stdint.h>

/**
 * @file
 * Draft status and diagnostic types. Functions and their common error/output
 * contract are declared in <libdnsp/dnsp.h>. Neither API nor ABI is stable.
 */



/** Library status code stored independently of a compiler's enum size.
 * These are library codes, not aliases for NTSTATUS or WERROR.
 * Use dnsp_status_name() for a symbolic name and dnsp_error for diagnostics.
 */
typedef uint32_t dnsp_status;

/** Library status categories; diagnostics and native codes provide further detail. */
enum {
    DNSP_OK = 0,                       /**< The operation completed successfully. */
    DNSP_ERROR_INVALID_ARGUMENT = 1,    /**< An input is missing, malformed or rejected as invalid. */
    DNSP_ERROR_NO_MEMORY = 2,           /**< A local or server allocation failed. */
    DNSP_ERROR_AUTHENTICATION = 3,      /**< Credentials or required RPC authentication/protection failed. */
    DNSP_ERROR_CREDENTIALS_EXPIRED = 4, /**< The selected credential cache has expired credentials. */
    DNSP_ERROR_ACCESS_DENIED = 5,       /**< The requested operation was denied. */
    DNSP_ERROR_ZONE_NOT_FOUND = 6,      /**< The selected or required DNS zone does not exist. */
    DNSP_ERROR_NODE_NOT_FOUND = 7,      /**< The requested DNS owner or tree node does not exist. */
    DNSP_ERROR_RECORD_NOT_FOUND = 8,    /**< The selected resource-record value was not found. */
    DNSP_ERROR_ALREADY_EXISTS = 9,      /**< A zone or record already exists, or conflicts with the request. */
    DNSP_ERROR_UNAVAILABLE = 10,        /**< A connection/read RPC failed without a more specific category. */
    DNSP_ERROR_TIMEOUT = 11,            /**< A connection or read timed out; uncertain writes use OUTCOME_UNKNOWN. */
    DNSP_ERROR_CONNECTION_LOST = 12,    /**< An established connection was reset or disconnected. */
    DNSP_ERROR_NOT_SUPPORTED = 13,      /**< The type or operation is not implemented/supported locally or remotely. */
    DNSP_ERROR_INVALID_RESPONSE = 14,   /**< A server/RPC reply is malformed or inconsistent. */
    DNSP_ERROR_SERVER = 15,             /**< The server returned an otherwise unclassified operation error. */
    DNSP_ERROR_PARTIAL_SUCCESS = 16,    /**< A compound operation partly succeeded; inspect its step reports. */
    DNSP_ERROR_OUTCOME_UNKNOWN = 17,    /**< A write may have reached the server; read back state before retrying. */
    DNSP_ERROR_INTERNAL = 18,           /**< A local RPC/event-loop or other internal operation failed. */
    /** Session expired; credentials may still be valid for reauthentication. */
    DNSP_ERROR_SESSION_EXPIRED = 19
};

/** Numbering system used to interpret dnsp_error.native_code. */
typedef uint32_t dnsp_error_source;

/** Origins of a diagnostic's native code, independent of its library status. */
enum {
    DNSP_ERROR_SOURCE_NONE = 0,     /**< No underlying native error; native_code is zero. */
    DNSP_ERROR_SOURCE_NTSTATUS = 1, /**< Samba RPC/transport NTSTATUS value. */
    DNSP_ERROR_SOURCE_WERROR = 2,   /**< DNS server operation WERROR value. */
    DNSP_ERROR_SOURCE_SYSTEM = 3,   /**< System errno value. */
    DNSP_ERROR_SOURCE_KRB5 = 4      /**< Kerberos error-code bit pattern; see native_code. */
};

/** Capacity of dnsp_error.message in bytes, including the terminating NUL. */
#define DNSP_ERROR_MESSAGE_CAPACITY 512

/** Required output of every fallible call; holds its status and diagnostics.
 * Each call overwrites the complete value, including clearing it on success.
 * Contains no borrowed pointers and needs no free. See dnsp.h for the contract.
 */
typedef struct dnsp_error {
    dnsp_status code; /**< Machine-readable library status; DNSP_OK means success. */

    /** Origin and numbering system of native_code; NONE on success. */
    dnsp_error_source source;
    /** Underlying error value, or zero when no native error is available.
     * NONE: library validation/no native code; NTSTATUS: Samba/RPC status;
     * WERROR: DNS operation status; SYSTEM: an actual errno value;
     * KRB5: a Kerberos error (signed 32-bit code stored as its uint32_t bits).
     * native_code is the original code in that source's numbering system,
     * for diagnostics only, not a replacement for the library's code field.
     */
    uint32_t native_code;

    /** NUL-terminated diagnostic text, possibly truncated; empty on success.
     * Never parse this text to obtain an error code or log secret inputs in it.
     */
    char message[DNSP_ERROR_MESSAGE_CAPACITY];
} dnsp_error;



/** Completion state of one named step in a compound operation. */
typedef uint32_t dnsp_step_state;

/** These values describe a step's STATE, not which action the step performs.
 * The enclosing result member names identify the actions: e.g. address/ptr,
 * add_new/delete_old, or create/configure_updates (see types.h).
 */
enum {
    /** No write was attempted: e.g. validation or an earlier step failed. */
    DNSP_STEP_NOT_STARTED = 0,
    /** A successful server response confirmed this step completed. */
    DNSP_STEP_SUCCEEDED = 1,
    /** A definite failure was observed; consult dnsp_step_result.error. */
    DNSP_STEP_FAILED = 2,
    /** A write may have reached the server, but no conclusive reply arrived. */
    DNSP_STEP_OUTCOME_UNKNOWN = 3
};

/** A single step's outcome, with independent, pointer-free diagnostics.
 * FAILED is not a general promise of rollback of server-side side effects.
 */
typedef struct dnsp_step_result {
    dnsp_step_state state; /**< Completion state; inspect it even when error.code is DNSP_OK. */
    dnsp_error error;      /**< Diagnostic captured for this step; zero-initialized if not started. */
} dnsp_step_result;

#endif /* LIBDNSP_ERROR_H */
