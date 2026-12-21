/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_PRIVATE_H
#define LIBDNSP_PRIVATE_H

#include <libdnsp/dnsp.h>
#include <stdbool.h>
#include <stdint.h>

/* Allocation details stay private; public callers never use talloc_free. */
#include <talloc.h>
#include <gen_ndr/ndr_dnsserver_c.h>

/* Shared opaque-object layouts and implementation interfaces. Generated RPC
 * types are private dependencies; this header is never installed.
 */
struct tevent_context;
struct loadparm_context;
struct cli_credentials;
struct dcerpc_pipe;



/* Operations: open/authenticate, execute synchronous RPC, close.
 * One active call per client. A principal change requires a new client.
 * No result may depend on this client's allocation tree after being returned.
 */
struct dnsp_client {
    TALLOC_CTX *mem_ctx;

    struct tevent_context *event_ctx;
    struct loadparm_context *loadparm;
    struct cli_credentials *credentials;
    struct dcerpc_pipe *pipe;

    char *server;
    dnsp_auth_type auth_type;

    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
};



/* Operations: create, deep-copy/set, view/get, free; convert to/from NDR;
 * use as old/new RR values for DNS reads/writes and compound operations.
 *
 * Owned strings, TXT entries and their data are allocated below mem_ctx.
 * A standalone record has an independent allocation root. A list entry's
 * storage belongs to its record-list result and is only borrowed by callers.
 * Replacing data must build a new allocation subtree before releasing the old.
 */
struct dnsp_record {
    TALLOC_CTX *mem_ctx;
    TALLOC_CTX *value_ctx;
    bool standalone;

    dnsp_record_view value;
    dnsp_record_metadata metadata;
};



/* Each returned resource has an independent root, never a client-owned root.
 * Subsequent calls and client close do not invalidate these snapshots.
 * Arrays, strings and nested records are released with the enclosing result.
 */

/* Operations: query properties, get basic info/additional properties, free. */
struct dnsp_zone {
    TALLOC_CTX *mem_ctx;

    dnsp_zone_info info;
    dnsp_zone_properties properties;
};

/* Operations: enumerate zones, count/index/get views, free. */
struct dnsp_zone_list {
    TALLOC_CTX *mem_ctx;

    size_t count;
    dnsp_zone_info *items;
};



/* Operations: enumerate direct children, count/index/get views, free.
 * Filtering RR types must not hide intermediate nodes needed for navigation.
 */
struct dnsp_node_list {
    TALLOC_CTX *mem_ctx;

    char *zone_name;
    char *parent_name;

    size_t count;
    dnsp_node_info *items;
};



/* Operations: read one owner's RRs with a type filter, count/index/get const
 * records, free. This is not an implicit recursive zone export.
 */
struct dnsp_record_list {
    TALLOC_CTX *mem_ctx;

    char *zone_name;
    char *owner_name;

    size_t count;
    struct dnsp_record *items;
};



/* Shared implementation interfaces. Never part of the installed API. */

/* Clear the complete status to DNSP_OK. Return false if error is NULL;
 * public operations must stop when their required status output is missing.
 */
bool dnsp_error_begin(dnsp_error *error);

/* Replace the complete status and format a bounded, owned message.
 * A NULL error is ignored; format and its arguments follow printf rules.
 */
void dnsp_error_set(dnsp_error *error, dnsp_status code,
                    dnsp_error_source source, uint32_t native_code,
                    const char *format, ...)
    __attribute__((format(printf, 5, 6)));

/* Translate RPC completion and server status into library diagnostics.
 * A failed NTSTATUS for a write means OUTCOME_UNKNOWN. Return true only when
 * both statuses succeed; leave error unchanged on success.
 */
bool dnsp_rpc_status(NTSTATUS status, WERROR result, bool write,
                     dnsp_error *error);

/* Copy a completed step's status and classify it as succeeded, failed or
 * outcome unknown before a later operation overwrites the shared error.
 * Both pointers must be non-NULL; unattempted steps remain zero-initialized.
 */
void dnsp_step_capture(dnsp_step_result *step, const dnsp_error *error);

/* Refine only the overall code after two dependent steps: unknown outcomes
 * take priority over partial success. Preserve the current native diagnostic
 * and the saved step results; perform no rollback. All pointers are required.
 */
void dnsp_compound_finish(dnsp_error *error,
                          const dnsp_step_result *first,
                          const dnsp_step_result *second);



/* Name helpers allocate returned strings below ctx and return NULL with an
 * error on failure. They do not clear a previous error on success.
 */

/* Validate ASCII/IDNA presentation, label and total lengths; copy in lowercase
 * without a trailing dot, except for root ".". Accept underscores and wildcards;
 * do not convert Unicode or check whether a name exists on the server.
 */
char *dnsp_name_normalize(TALLOC_CTX *ctx, const char *name, dnsp_error *error);

/* Missing or invalid mandatory names never compare equal. */
bool dnsp_required_name_equal(const char *a, const char *b);

/* Compare numeric addresses of the given family (AF_INET or AF_INET6).
 * Missing or malformed addresses never compare equal.
 */
bool dnsp_address_equal(int family, const char *a, const char *b);

/* Normalize a target and append the absolute-name dot; preserve root ".". */
char *dnsp_name_target(TALLOC_CTX *ctx, const char *name, dnsp_error *error);

/* Resolve "@", relative names and in-zone absolute names to a relative owner.
 * zone must already be normalized; reject explicit absolute names outside it
 * and expanded names exceeding the DNS length limit.
 */
char *dnsp_name_owner(TALLOC_CTX *ctx, const char *zone, const char *name,
                      dnsp_error *error);

/* Expand a normalized zone and relative owner to an absolute name with a dot.
 * "@" denotes the zone itself; inputs must already have passed validation.
 */
char *dnsp_name_absolute(TALLOC_CTX *ctx, const char *zone, const char *owner,
                         dnsp_error *error);

/* Test a case-insensitive suffix at a label boundary, including the zone apex.
 * Ignore a trailing dot; root contains every name. Inputs must be non-NULL,
 * validated names. No DNS lookup; Samba may initialize its shared charset state.
 */
bool dnsp_name_in_zone(const char *absolute, const char *zone);

/* Build an in-addr.arpa/ip6.arpa owner without a trailing dot from an A/AAAA
 * address. record must be non-NULL; selecting a reverse zone is a separate step.
 */
char *dnsp_reverse_name(TALLOC_CTX *ctx, const dnsp_record *record,
                        dnsp_error *error);



/* Validate and deep-copy a value into a new child context, then replace the old
 * value. Preserve the old value on failure; self-borrowed views are safe.
 * record and its mem_ctx must be initialized; report failure through error.
 */
bool dnsp_record_assign(dnsp_record *record, const dnsp_record_view *view,
                        dnsp_error *error);

/* Reject NULL records and the unimplemented NS/SOA server-editing paths.
 * This is a local capability check, not a server permission check; it does
 * not fully validate the value or clear error on success.
 */
bool dnsp_record_writable(const dnsp_record *record, dnsp_error *error);

/* Encode an already validated value for RPC. Borrow its strings; only the TXT
 * descriptor array is allocated below ctx. Keep the value and ctx alive through
 * the call. out is required; return false with error if conversion fails.
 */
bool dnsp_record_to_rpc(TALLOC_CTX *ctx, const dnsp_record_view *view,
                        struct DNS_RPC_RECORD_BUF *out, dnsp_error *error);

/* Decode and validate a server RR, then deep-copy it into an initialized record.
 * Retain no pointers into the RPC response. Preserve the old record on failure;
 * malformed data is INVALID_RESPONSE, unsupported types are NOT_SUPPORTED.
 */
bool dnsp_record_from_rpc(dnsp_record *record, const struct DNS_RPC_RECORD *in,
                          dnsp_error *error);



/* RPC wrappers synchronously drive the client's event loop with its request
 * timeout. Require a connected client, valid input/output storage and an
 * initialized non-NULL error; return false with diagnostics on failure.
 * Response allocations belong to ctx, not to independent public results.
 */

/* Execute DnssrvQuery2 for a zone/server property; return the tagged response
 * through type/data. This is a read; zone may be NULL for server queries.
 */
bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error);

/* Execute the read-only EnumZones complex operation with a tagged input and
 * return its tagged response. This helper is not a generic complex-operation API.
 */
bool dnsp_rpc_complex(dnsp_client *client, TALLOC_CTX *ctx,
                      enum DNS_RPC_TYPEID input_type,
                      union DNSSRV_RPC_UNION input,
                      enum DNS_RPC_TYPEID *type,
                      union DNSSRV_RPC_UNION *data, dnsp_error *error);

/* Execute DnssrvOperation2 with a tagged input, treating it as a write for
 * outcome classification. zone may be NULL for server-level operations.
 */
bool dnsp_rpc_operation(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                        const char *operation, enum DNS_RPC_TYPEID type,
                        union DNSSRV_RPC_UNION data, dnsp_error *error);

/* Enumerate records/nodes using an RR filter and additional view flags.
 * Return the raw response through out; refine a missing-owner error to a
 * missing-zone error if a follow-up zone query confirms that distinction.
 * zone/owner must already be normalized; expand non-apex owners for the wire.
 */
bool dnsp_rpc_enum(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                   const char *owner, dnsp_record_type type, uint32_t flags,
                   struct DNS_RPC_RECORDS_ARRAY **out, dnsp_error *error);

/* Submit an add, remove or replacement RR update; unused add/remove is NULL.
 * Borrow input buffers through completion, classify RPC failures as unknown
 * writes and refine definitive missing-owner errors with a zone query.
 * Never retry the write or roll it back.
 */
bool dnsp_rpc_update(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                     const char *owner, struct DNS_RPC_RECORD_BUF *add,
                     struct DNS_RPC_RECORD_BUF *remove, dnsp_error *error);

#endif /* LIBDNSP_PRIVATE_H */
