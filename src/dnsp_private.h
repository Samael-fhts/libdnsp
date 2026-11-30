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
};



/* Each returned resource has an independent root, never a client-owned root.
 * Subsequent calls and client close do not invalidate these snapshots.
 * Arrays, strings and nested records are released with the enclosing result.
 */

/* Operations: query zone properties, get a dnsp_zone_info view, free. */
struct dnsp_zone {
    TALLOC_CTX *mem_ctx;

    dnsp_zone_info info;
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
bool dnsp_error_begin(dnsp_error *error);
void dnsp_error_set(dnsp_error *error, dnsp_status code,
                    dnsp_error_source source, uint32_t native_code,
                    const char *format, ...)
    __attribute__((format(printf, 5, 6)));
bool dnsp_rpc_status(NTSTATUS status, WERROR result, bool write,
                     dnsp_error *error);
void dnsp_step_capture(dnsp_step_result *step, const dnsp_error *error);
void dnsp_compound_finish(dnsp_error *error,
                          const dnsp_step_result *first,
                          const dnsp_step_result *second);



char *dnsp_name_normalize(TALLOC_CTX *ctx, const char *name, dnsp_error *error);
char *dnsp_name_target(TALLOC_CTX *ctx, const char *name, dnsp_error *error);
char *dnsp_name_owner(TALLOC_CTX *ctx, const char *zone, const char *name,
                      dnsp_error *error);
char *dnsp_name_absolute(TALLOC_CTX *ctx, const char *zone, const char *owner,
                         dnsp_error *error);
bool dnsp_name_in_zone(const char *absolute, const char *zone);
char *dnsp_reverse_name(TALLOC_CTX *ctx, const dnsp_record *record,
                        dnsp_error *error);



bool dnsp_record_assign(dnsp_record *record, const dnsp_record_view *view,
                        dnsp_error *error);
bool dnsp_record_writable(const dnsp_record *record, dnsp_error *error);
bool dnsp_record_equal(const dnsp_record *a, const dnsp_record *b);
bool dnsp_record_to_rpc(TALLOC_CTX *ctx, const dnsp_record_view *view,
                        struct DNS_RPC_RECORD_BUF *out, dnsp_error *error);
bool dnsp_record_from_rpc(dnsp_record *record, const struct DNS_RPC_RECORD *in,
                          dnsp_error *error);



bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error);
bool dnsp_rpc_complex(dnsp_client *client, TALLOC_CTX *ctx,
                      enum DNS_RPC_TYPEID input_type,
                      union DNSSRV_RPC_UNION input,
                      enum DNS_RPC_TYPEID *type,
                      union DNSSRV_RPC_UNION *data, dnsp_error *error);
bool dnsp_rpc_operation(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                        const char *operation, enum DNS_RPC_TYPEID type,
                        union DNSSRV_RPC_UNION data, dnsp_error *error);
bool dnsp_rpc_enum(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                   const char *owner, dnsp_record_type type, uint32_t flags,
                   struct DNS_RPC_RECORDS_ARRAY **out, dnsp_error *error);
bool dnsp_rpc_update(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                     const char *owner, struct DNS_RPC_RECORD_BUF *add,
                     struct DNS_RPC_RECORD_BUF *remove, dnsp_error *error);

#endif /* LIBDNSP_PRIVATE_H */
