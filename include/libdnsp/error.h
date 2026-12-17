/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_ERROR_H
#define LIBDNSP_ERROR_H

#include <stdint.h>

/**
 * @file
 * @brief Status codes, native diagnostics and individual write outcomes.
 * @see @ref dnsp_errors, @ref dnsp_writes
 */



/** @brief Library status code. */
typedef uint32_t dnsp_status;

/** Values of dnsp_error::code, independent of the underlying error source. */
enum {
    DNSP_OK = 0,                       /**< Success. */
    DNSP_ERROR_INVALID_ARGUMENT = 1,    /**< Missing or invalid input, including malformed configuration. */
    DNSP_ERROR_NO_MEMORY = 2,           /**< Memory allocation failed locally or on the DC. */
    DNSP_ERROR_AUTHENTICATION = 3,      /**< Unusable credentials or insufficient RPC protection. */
    DNSP_ERROR_CREDENTIALS_EXPIRED = 4, /**< The selected cache has expired tickets and none are usable. */
    DNSP_ERROR_ACCESS_DENIED = 5,       /**< Permission denied locally or on the DC. */
    DNSP_ERROR_ZONE_NOT_FOUND = 6,      /**< The zone does not exist on this DC. */
    DNSP_ERROR_NODE_NOT_FOUND = 7,      /**< The owner or parent node does not exist. */
    DNSP_ERROR_RECORD_NOT_FOUND = 8,    /**< No record matches the requested value. */
    DNSP_ERROR_ALREADY_EXISTS = 9,      /**< An existing zone or record conflicts with the request. */
    DNSP_ERROR_UNAVAILABLE = 10,        /**< Connection, read, configuration access or cache I/O failed. */
    DNSP_ERROR_TIMEOUT = 11,            /**< Connection or read timeout. */
    DNSP_ERROR_CONNECTION_LOST = 12,    /**< An established connection was interrupted. */
    DNSP_ERROR_NOT_SUPPORTED = 13,      /**< Unsupported operation, record type or cache backend. */
    DNSP_ERROR_INVALID_RESPONSE = 14,   /**< Malformed or inconsistent server reply. */
    DNSP_ERROR_SERVER = 15,             /**< Server error with no more specific status. */
    DNSP_ERROR_PARTIAL_SUCCESS = 16,    /**< The first write succeeded and the second failed. */
    DNSP_ERROR_OUTCOME_UNKNOWN = 17,    /**< The DC may have applied the @ref dnsp_writes "write". */
    DNSP_ERROR_INTERNAL = 18,           /**< Reserved. */
    /** The session expired. The credentials may still be valid for a new connection. */
    DNSP_ERROR_SESSION_EXPIRED = 19
};

/** @brief Origin of dnsp_error::native_code. */
typedef uint32_t dnsp_error_source;

/** Values of dnsp_error::source. */
enum {
    DNSP_ERROR_SOURCE_NONE = 0,     /**< No native error code. */
    DNSP_ERROR_SOURCE_NTSTATUS = 1, /**< RPC or transport status from Samba. */
    DNSP_ERROR_SOURCE_WERROR = 2,   /**< Operation result from the DNS server. */
    DNSP_ERROR_SOURCE_SYSTEM = 3,   /**< Reserved for errno. */
    DNSP_ERROR_SOURCE_KRB5 = 4      /**< Signed Kerberos code stored as `uint32_t` without changing its bits. */
};

/** Capacity of dnsp_error::message in bytes, including the terminating NUL. */
#define DNSP_ERROR_MESSAGE_CAPACITY 512

/**
 * @brief Status and diagnostics for one call.
 *
 * On success, `source` is DNSP_ERROR_SOURCE_NONE, `native_code` is zero and
 * `message` is empty.
 */
typedef struct dnsp_error {
    dnsp_status code; /**< @ref DNSP_OK or a `DNSP_ERROR_*` status. */

    /** Identifies the numbering system for `native_code`. */
    dnsp_error_source source;
    /** Original error code, or zero when unavailable. */
    uint32_t native_code;

    /** NUL-terminated diagnostic text, subject to truncation and wording changes. */
    char message[DNSP_ERROR_MESSAGE_CAPACITY];
} dnsp_error;



/** @brief Outcome of one step in a multi-step write. */
typedef uint32_t dnsp_step_state;

/** Values of dnsp_step_result::state. */
enum {
    /** Skipped because validation or a preceding step did not succeed. */
    DNSP_STEP_NOT_STARTED = 0,
    /** The DC confirmed the write. */
    DNSP_STEP_SUCCEEDED = 1,
    /** Definite failure with diagnostics in dnsp_step_result::error. */
    DNSP_STEP_FAILED = 2,
    /** The write may have reached the DC, but no conclusive reply arrived. */
    DNSP_STEP_OUTCOME_UNKNOWN = 3
};

/**
 * @brief Status of one step in a @ref dnsp_writes "compound write".
 *
 * Only `state` distinguishes a skipped step from a successful one:
 * both have `error.code == DNSP_OK`.
 */
typedef struct dnsp_step_result {
    dnsp_step_state state; /**< Completion state. */
    dnsp_error error;      /**< Step diagnostics, zeroed for DNSP_STEP_NOT_STARTED. */
} dnsp_step_result;

#endif /* LIBDNSP_ERROR_H */
