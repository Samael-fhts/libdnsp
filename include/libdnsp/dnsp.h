/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_DNSP_H
#define LIBDNSP_DNSP_H

/**
 * @file
 * Public functions of the draft libdnsp C API, usable from C11 and C++.
 * Public data descriptions live in types.h, diagnostics in error.h.
 * The API/ABI is preliminary. See individual functions for ownership rules.
 *
 * Ownership: clients own connections; standalone records and query results
 * own their data independently of clients. Views borrow strings/arrays from
 * those owners. Small pointer-free errors and step reports are caller values.
 * Unless documented otherwise, textual inputs are NUL-terminated and borrowed
 * until the synchronous call returns; retained data is copied by the library.
 *
 * Common contract for fallible functions (those taking dnsp_error *):
 * - error is required and must point to writable caller-owned storage. Passing
 *   NULL violates the contract. No global/client-owned last_error exists.
 * - Every call overwrites the complete error value. On success code is DNSP_OK,
 *   source is NONE, native_code is zero and message is empty. On failure code
 *   describes the category. Status is not duplicated as a function return.
 * - Objects, borrowed pointers and value descriptions are returned directly.
 *   An owning-pointer return is non-NULL on success, including for empty lists.
 *   On failure, object/borrowed-pointer returns are NULL and output views are
 *   zero-initialized. A view's strings/arrays still belong to its source owner;
 *   returning a structure by value does not deep-copy that data.
 * - Functions with no data result return void; inspect error->code afterwards.
 * - Existing objects passed for modification remain intact on local failure.
 *   Server writes have no general rollback guarantee. A transport failure may
 *   leave their outcome unknown; writes must not be blindly retried.
 * - Compound calls return a step report by value, also on failure. All steps
 *   start as NOT_STARTED; completed results survive a later step's failure.
 *   Validation/preflight failure is reported in error before any step starts.
 *   An uncertain step sets error->code to OUTCOME_UNKNOWN; otherwise a failure
 *   after success sets it to PARTIAL_SUCCESS. Step errors retain the specific
 *   causes. The report is not discarded or zeroed after partial execution.
 *
 * Count accessors and release functions cannot fail. Count(NULL) is zero;
 * free/close(NULL) is a no-op. This does not permit use after release.
 */

#include <libdnsp/error.h>
#include <libdnsp/types.h>

#ifdef __cplusplus
extern "C" {
#endif



/* Diagnostics. */

/** Return a symbolic status name, or "DNSP_ERROR_UNKNOWN" for an unknown code.
 * The returned string is static, process-lifetime storage; never free it.
 * This is a diagnostic identifier, not a localized user-facing message.
 */
const char *dnsp_status_name(dnsp_status status);



/* Connection. */

/** Authenticate and open the DNS RPC connection to options->server.
 * Inputs are borrowed until return; any retained data is copied. The selected
 * auth union member must match auth_type; Kerberos requires ccache_name.
 * Missing/empty/expired caches are rejected; anonymous RPC is never accepted.
 * Returns a new owned client on success, or NULL with an error on failure.
 * Create/use/close each client on the same thread. One active call per client,
 * with no concurrent close; explicit cancellation is not provided.
 * Different clients do not share mutable result storage.
 * No automatic reconnect/replay of writes is promised. After a transport error
 * the caller may close/reopen; a principal change always requires a new client.
 */
dnsp_client *dnsp_client_open(const dnsp_client_options *options,
                              dnsp_error *error);

/** Release the library-owned struct dnsp_client after all calls have returned.
 * Caller-owned dnsp_client_options/dnsp_kerberos_auth structures are not freed.
 * The application's Kerberos credential cache and its tickets are not destroyed.
 * Does not invalidate independent results or roll back writes. NULL is allowed.
 */
void dnsp_client_close(dnsp_client *client);



/* Zones. Returned snapshots survive subsequent calls and client close.
 * Their views expire only when the owning snapshot/list is freed.
 */

/** Read the DC's forward and reverse zones into an owned list.
 * An empty enumeration is a successful empty list, not a missing-zone error.
 * Each entry is a zone summary; use dnsp_zone_query for detailed properties.
 */
dnsp_zone_list *dnsp_zones_list(dnsp_client *client, dnsp_error *error);

/** Number of zone entries; returns zero for NULL. */
size_t dnsp_zone_list_count(const dnsp_zone_list *zones);

/** Return a zone-summary view by value for a zero-based index.
 * Strings belong to zones. An invalid index sets error->code to
 * INVALID_ARGUMENT and returns a zero-initialized view.
 * A summary's detailed fields (partition/DN, update mode and state flags) are
 * not authoritative; query the named zone before using these properties.
 */
dnsp_zone_info dnsp_zone_list_get(const dnsp_zone_list *zones,
                                  size_t index,
                                  dnsp_error *error);

/** Release a zone list and all strings borrowed from it; NULL is allowed. */
void dnsp_zone_list_free(dnsp_zone_list *zones);

/** Fetch detailed properties of a named zone into an owned snapshot. */
dnsp_zone *dnsp_zone_query(dnsp_client *client,
                           const char *zone_name,
                           dnsp_error *error);

/** Return a property view by value; its strings belong to zone. No RPC. */
dnsp_zone_info dnsp_zone_get_info(const dnsp_zone *zone, dnsp_error *error);

/** Release a zone-property snapshot and its borrowed strings; NULL allowed. */
void dnsp_zone_free(dnsp_zone *zone);

/** Create/configure a primary AD zone and return the step report by value.
 * Server creation supplies initial SOA/NS; this is not an NS/SOA editing API.
 * If configuration fails after creation, the zone remains and the function
 * reports partial success. There is no automatic deletion/rollback.
 */
dnsp_zone_create_result dnsp_zone_create(dnsp_client *client,
                                         const dnsp_zone_create_options *options,
                                         dnsp_error *error);

/** Delete the named AD zone AND its contents. No implicit confirmation dialog.
 * Existing local snapshots remain valid but may no longer match the server.
 * Non-AD-integrated zones (including the root-hints cache) are not supported.
 */
void dnsp_zone_delete(dnsp_client *client,
                      const char *zone_name,
                      dnsp_error *error);



/* DNS-tree navigation.
 * Parent/owner names accept relative names, in-zone absolute names with or
 * without a trailing dot, and @ for the zone apex. Root . is distinct from @.
 */

/** Enumerate immediate children, including intermediate names without RRs.
 * parent_name == "@" starts at the zone apex. The owned result is independent
 * of the client. Walk successive parents to traverse the complete zone tree.
 * A valid leaf gives an empty list; an absent parent gives NODE_NOT_FOUND.
 */
dnsp_node_list *dnsp_nodes_list(dnsp_client *client,
                                const char *zone_name,
                                const char *parent_name,
                                dnsp_error *error);

/** Number of child names; returns zero for NULL. */
size_t dnsp_node_list_count(const dnsp_node_list *nodes);

/** Return a zero-based child view by value; strings belong to nodes.
 * An invalid index sets error->code to INVALID_ARGUMENT and returns a zero view.
 */
dnsp_node_info dnsp_node_list_get(const dnsp_node_list *nodes,
                                  size_t index,
                                  dnsp_error *error);

/** Release a child-name list and its borrowed strings; NULL is allowed. */
void dnsp_node_list_free(dnsp_node_list *nodes);



/* Local RR objects: no RPC in create/set/get/free. */

/** Validate/deep-copy a view into a new standalone owned record. No RPC.
 * Allows all nine readable types; representing NS/SOA locally is not a write.
 */
dnsp_record *dnsp_record_create(const dnsp_record_view *view, dnsp_error *error);

/** Replace the full local value of a standalone mutable record. No RPC.
 * Deep-copies before releasing old storage; input may be this record's view.
 * Does not accept list-owned records, which are exposed as const.
 */
void dnsp_record_set(dnsp_record *record,
                     const dnsp_record_view *view,
                     dnsp_error *error);

/** Fill a complete shallow view of a standalone or list-owned record. No RPC.
 * out_view is required and cleared on failure. It may be on the stack;
 * strings/arrays still belong to record. Passing the view by pointer avoids
 * an aggregate containing a union in the function's return ABI.
 */
void dnsp_record_get(const dnsp_record *record,
                     dnsp_record_view *out_view,
                     dnsp_error *error);

/** Free only a standalone record, never a borrowed list entry. NULL allowed. */
void dnsp_record_free(dnsp_record *record);



/* Server RR operations.
 * Owner-name rules are the same as in tree navigation. An absolute out-of-zone
 * owner must not redirect a write to another zone. RR targets are absolute,
 * never zone-expanded. Writes support A/AAAA/CNAME/MX/PTR/SRV/TXT only;
 * NS/SOA server editing is reserved but currently stubbed: writes (including
 * TTL and rename) set error->code to NOT_SUPPORTED before sending any request.
 */

/** Read one owner's records, filtered by one type or DNSP_TYPE_ALL.
 * Returns an owned snapshot independent of the client. This is not recursive
 * enumeration. A present owner with no matching records gives an empty list;
 * an absent owner gives NODE_NOT_FOUND. Unsupported RR decoding is reported
 * as NOT_SUPPORTED, never silently omitted from an ALL result.
 */
dnsp_record_list *dnsp_records_list(dnsp_client *client,
                                    const char *zone_name,
                                    const char *owner_name,
                                    dnsp_record_type type,
                                    dnsp_error *error);

/** Number of RRs in a result; returns zero for NULL. */
size_t dnsp_record_list_count(const dnsp_record_list *records);

/** Borrow a const record at a zero-based index. No allocation or RPC.
 * The record is valid until records is freed; do not set/free it separately.
 * An invalid index sets error->code to INVALID_ARGUMENT and returns NULL.
 */
const dnsp_record *dnsp_record_list_get(const dnsp_record_list *records,
                                        size_t index,
                                        dnsp_error *error);

/** Release the list, all records and their views; NULL is allowed. */
void dnsp_record_list_free(dnsp_record_list *records);

/** Add one RR. Does not create PTR or modify other local record objects. */
void dnsp_record_add(dnsp_client *client,
                     const char *zone_name,
                     const char *owner_name,
                     const dnsp_record *record,
                     dnsp_error *error);

/** Replace one RR identified by old_record with new_record at the same owner.
 * Sends both values to the server; does not implement a separate delete/add
 * sequence or mutate either local value. Old data identifies the RR, not a
 * version token: this is no guarantee against concurrent edits or TTL changes.
 * NS/SOA editing uses this same function, but its implementation is pending:
 * it currently returns NOT_SUPPORTED without RPC or changes to local records.
 */
void dnsp_record_update(dnsp_client *client,
                        const char *zone_name,
                        const char *owner_name,
                        const dnsp_record *old_record,
                        const dnsp_record *new_record,
                        dnsp_error *error);

/** Delete one matching RR, not its entire RRset/subtree; no PTR cleanup.
 * Server deletion of a node's last RR may remove the stored node itself.
 */
void dnsp_record_delete(dnsp_client *client,
                        const char *zone_name,
                        const char *owner_name,
                        const dnsp_record *record,
                        dnsp_error *error);

/** Change the server TTL of one matching RR, leaving its data unchanged.
 * Does not change this local snapshot or update all RRs in the RRset.
 * The application is responsible for RRset-wide TTL consistency.
 */
void dnsp_record_update_ttl(dnsp_client *client,
                            const char *zone_name,
                            const char *owner_name,
                            const dnsp_record *record,
                            uint32_t ttl_seconds,
                            dnsp_error *error);



/* Compound writes, with named per-step results. */

/** Add at the new owner, then delete at the old owner; return the step report.
 * Prevalidate inputs; never delete the old RR if the add fails/is uncertain.
 * If deletion fails after successful add, keep both and report partial success.
 * There is no automatic rollback or update of related PTR/alias records.
 */
dnsp_record_rename_result dnsp_record_rename(
    dnsp_client *client,
    const dnsp_record_rename_request *request,
    dnsp_error *error);

/** Create an address RR, then its PTR; return both step outcomes by value.
 * Preflight zone lookup/validation happens before either write; this does not
 * lock zones. On address failure/uncertain outcome, do not attempt PTR. On PTR
 * failure leave the address RR in place; report each step independently.
 * Read-back/refresh, retries and user confirmation remain with the application.
 */
dnsp_address_ptr_result dnsp_address_ptr_create(
    dnsp_client *client,
    const dnsp_address_ptr_request *request,
    dnsp_error *error);



#ifdef __cplusplus
}
#endif

#endif /* LIBDNSP_DNSP_H */
