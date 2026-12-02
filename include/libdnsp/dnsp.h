/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_DNSP_H
#define LIBDNSP_DNSP_H

/**
 * @file
 * @brief Synchronous DNS administration API for Samba AD domain controllers.
 *
 * The public interface is usable from C11 and C++ without Samba or Qt types.
 * Data structures are declared in types.h; status codes and diagnostics are
 * declared in error.h. The API and ABI are preliminary.
 *
 * @section dnsp_calls Execution and client lifetime
 * All calls complete synchronously. Functions that contact the domain
 * controller (DC) can block; run them outside a graphical application's UI
 * thread. Create, use and close a client in the same worker thread. Do not
 * overlap calls on one client or close it while a call is running. There is
 * no explicit cancellation API, automatic reconnection or replay of writes.
 * A compound operation may issue several RPC requests; its total duration
 * is not limited to one request_timeout_ms interval.
 *
 * @section dnsp_memory Ownership and borrowed views
 * A client owns its connection, not the results returned by read operations.
 * Every returned zone, list or standalone record has independent storage and
 * must be released with its matching dnsp_*_free() function, never free().
 * Results remain valid after subsequent RPC calls and dnsp_client_close().
 *
 * A view is a small structure containing borrowed pointers, not a deep copy.
 * Do not modify or free its strings/arrays. They remain valid only while
 * their owning object exists; replacing a standalone record also invalidates
 * its previous views. Copy data that must outlive that owner. Error structures
 * and compound-operation reports contain no pointers and need no release.
 *
 * Unless stated otherwise, input pointers are borrowed only until the call
 * returns. Retained values are copied. Do not modify input storage during a
 * call. A parameter documented as required must not be NULL. Count accessors
 * accept NULL and return zero; release functions accept NULL and do nothing.
 * Neither rule permits using an already released object.
 *
 * @section dnsp_names DNS name conventions
 * DNS names use ASCII presentation; convert international names to IDNA
 * A-labels before calling the API. Names are case-insensitive. Zone names
 * accept an optional final dot; returned zone names are lowercase without
 * that dot, except the DNS root name, ".".
 *
 * An owner is the name to which records belong, not a record's target.
 * Owner/parent parameters accept "@" for the selected zone's apex, a relative
 * name such as "www" or "_ldap._tcp", or an absolute name inside that zone.
 * For zone "example.org", "www", "www.example.org" and "www.example.org."
 * identify the same owner. A name with a final dot outside the zone is
 * rejected; a name without a final dot that does not already end in the zone
 * is treated as relative. Use the final dot to make absolute intent explicit.
 * The root name "." is not an alias for the apex of an ordinary zone.
 * Returned node names are relative to the zone, not to the enumerated parent.
 *
 * Names stored in RR data (CNAME/PTR/NS targets, MX exchange, SRV target and
 * SOA names) are absolute, even when supplied without a final dot. The zone
 * is never appended to them. Returned target names have a final dot.
 * RR means resource record; an RRset contains records of one type at one owner.
 *
 * @section dnsp_errors Status and output parameters
 * Every fallible function takes a required, writable dnsp_error pointer.
 * Its previous contents need not be initialized: each call overwrites the
 * entire structure. On success, code is DNSP_OK, source is
 * DNSP_ERROR_SOURCE_NONE, native_code is zero and message is empty. On failure,
 * code is the machine-readable library status; source/native_code identify
 * an underlying error when available. message is diagnostic text, not a
 * stable string to parse. There is no global or client-owned last error.
 *
 * Pointer-returning functions return NULL on failure. A successful empty list
 * is a non-NULL owned result with a count of zero. Failed view accessors return
 * or write a zero-initialized view. Functions returning void report success
 * or failure through error->code. Error lists in individual function comments
 * highlight relevant cases; they are not exhaustive. RPC calls can also fail
 * due to authentication, expired sessions, access restrictions, unavailable
 * servers, timeouts, lost connections or invalid server responses.
 *
 * @section dnsp_writes Server writes and compound results
 * A successful local record_create/set call changes only an in-memory object;
 * use an explicit server operation to change DNS. Server writes currently
 * support A, AAAA, CNAME, MX, PTR, SRV and TXT. NS/SOA can be represented and
 * read, but server editing is not implemented and returns
 * DNSP_ERROR_NOT_SUPPORTED before a write request is sent.
 *
 * Server operations are not general transactions. DNSP_ERROR_OUTCOME_UNKNOWN
 * means a write may have reached the server without a conclusive reply:
 * inspect current server state before retrying. Do not interpret a failure
 * as a general promise that no server-side side effects occurred.
 *
 * Compound functions return per-step reports even on failure. Steps begin as
 * DNSP_STEP_NOT_STARTED; validation/preflight failures leave writes unstarted.
 * Confirmed writes are DNSP_STEP_SUCCEEDED. A later definite failure gives
 * an overall DNSP_ERROR_PARTIAL_SUCCESS; an uncertain write gives
 * DNSP_ERROR_OUTCOME_UNKNOWN. Each step retains its own specific error.
 * Reports require no release. The library does not automatically roll back
 * completed steps, refresh the application's snapshots or retry writes.
 */

#include <libdnsp/error.h>
#include <libdnsp/types.h>

#ifdef __cplusplus
extern "C" {
#endif



/* Diagnostics. */

/**
 * @brief Get the symbolic name of a library status code.
 *
 * @param[in] status A dnsp_status value, normally taken from dnsp_error.code.
 *     Values not defined by this library version are also accepted.
 * @return A non-NULL, NUL-terminated, static string such as "DNSP_OK" or
 *     "DNSP_ERROR_ACCESS_DENIED"; "DNSP_ERROR_UNKNOWN" for an unrecognized code.
 *     The caller must not modify or free it. It remains valid for the process
 *     lifetime and is not a localized user-facing error message.
 *
 * This function performs no RPC and has no error output.
 */
const char *dnsp_status_name(dnsp_status status);



/* Connection. */

/**
 * @brief Authenticate and open a sealed DNS RPC connection to one DC.
 *
 * @param[in] options Required connection description. server is a nonempty
 *     DC hostname or address, not an RPC binding string or URL; use the DC's
 *     DNS hostname for Kerberos service identification. auth_type selects
 *     exactly one auth union member: DNSP_AUTH_KERBEROS requires a nonempty,
 *     explicit auth.kerberos.ccache_name (for example "FILE:/path/to/ccache");
 *     DNSP_AUTH_NTLM requires auth.ntlm.username and a non-NULL password, with
 *     an optional domain (NULL means an empty domain). Passwords are secret
 *     inputs and must not be logged by the application.
 *     connect_timeout_ms and request_timeout_ms are in milliseconds; zero
 *     selects 30000 for each. The request timeout applies to each RPC, not to
 *     a whole multi-request operation. Blocking DNS/GSS work can delay
 *     observation of the connection deadline. The description and its strings
 *     remain caller-owned; retained values are copied before return.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK means
 *     that the authenticated connection is ready. No initialization is needed.
 * @return A new owned client on success, or NULL on failure. Release it once
 *     with dnsp_client_close(), in the same thread that opened it.
 *
 * The call performs network I/O and requires RPC privacy (authentication and
 * encryption). It never falls back from Kerberos to NTLM or accepts anonymous
 * authentication. The caller must obtain Kerberos credentials beforehand;
 * a missing, empty, not-yet-valid or expired cache is rejected.
 *
 * @par Errors
 * DNSP_ERROR_INVALID_ARGUMENT for invalid options;
 * DNSP_ERROR_AUTHENTICATION for unusable credentials or inadequate protection;
 * DNSP_ERROR_CREDENTIALS_EXPIRED for an expired selected cache;
 * DNSP_ERROR_NO_MEMORY for allocation failure. Network/RPC errors are reported
 * as described in @ref dnsp_errors.
 *
 * @warning Do not use the client concurrently or move its use to another
 *     thread. There is no automatic reconnect or write replay. Reopen after
 *     transport failure as appropriate; changing identity requires a new client.
 * @see dnsp_client_close
 */
dnsp_client *dnsp_client_open(const dnsp_client_options *options,
                              dnsp_error *error);

/**
 * @brief Close a client connection and release its library-owned resources.
 *
 * @param[in] client Client returned by dnsp_client_open(), or NULL for no
 *     action. A non-NULL pointer becomes invalid after this call; do not close
 *     it twice or use it for another operation.
 *
 * @pre All calls using this client have returned. Call in the thread that
 *     opened the client; do not use close as cancellation of an active call.
 *
 * Does not free the caller's options/authentication descriptions, destroy the
 * selected Kerberos cache or remove its tickets. Independently owned results
 * and standalone records remain valid. Closing does not undo server writes.
 * This function has no status output.
 * @see dnsp_client_open
 */
void dnsp_client_close(dnsp_client *client);



/* Zones. Returned snapshots survive subsequent calls and client close.
 * Their views expire only when the owning snapshot/list is freed.
 */

/**
 * @brief Read the selected DC's forward and reverse zones.
 *
 * @param[in] client Required open client identifying the DC and credentials.
 *     The function borrows it and does not close it.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; otherwise a local validation/allocation or RPC/server error.
 * @return An owned zone-list snapshot, including a non-NULL empty list when
 *     no zones are returned; NULL on failure. Release with
 *     dnsp_zone_list_free(). The list survives closing the client.
 *
 * This is a read-only network operation. Entries contain summaries, not a
 * substitute for dnsp_zone_query() when detailed/current properties are needed.
 * The result is a snapshot, not a live subscription to subsequent DNS changes.
 * @see dnsp_zone_list_count, dnsp_zone_list_get, dnsp_zone_query
 */
dnsp_zone_list *dnsp_zones_list(dnsp_client *client, dnsp_error *error);

/**
 * @brief Get the number of entries in a zone-list snapshot.
 *
 * @param[in] zones Zone list returned by dnsp_zones_list(), or NULL.
 * @return The number of entries, or zero when zones is NULL. Zero does not
 *     distinguish a successful empty list from a failed list-producing call;
 *     inspect that call's error output first.
 *
 * No allocation or RPC is performed; the list is not modified.
 */
size_t dnsp_zone_list_count(const dnsp_zone_list *zones);

/**
 * @brief Borrow the summary of one zone in a list.
 *
 * @param[in] zones Required live zone-list snapshot from dnsp_zones_list().
 * @param[in] index Zero-based index, less than dnsp_zone_list_count(zones).
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_INVALID_ARGUMENT for NULL zones or an invalid index.
 * @return A shallow dnsp_zone_info view by value, or a zero-initialized view
 *     on failure. Pointer fields borrow read-only storage from zones and must
 *     not be freed. They become invalid when dnsp_zone_list_free(zones) runs.
 *
 * No allocation or RPC is performed. Copying the view does not copy its strings
 * or extend their lifetime. For detailed partition/DN, update mode and state
 * information, query the zone with dnsp_zone_query() rather than treating
 * an enumeration summary as authoritative.
 */
dnsp_zone_info dnsp_zone_list_get(const dnsp_zone_list *zones,
                                  size_t index,
                                  dnsp_error *error);

/**
 * @brief Release a zone-list snapshot and all storage owned by it.
 *
 * @param[in] zones Owned result of dnsp_zones_list(), or NULL for no action.
 *     A non-NULL list and every string borrowed from it become invalid.
 *
 * Does not delete server zones, close the client or free separate zone-query
 * results. No error output is needed. Do not release the same list twice.
 */
void dnsp_zone_list_free(dnsp_zone_list *zones);

/**
 * @brief Read detailed properties of one existing zone from the DC.
 *
 * @param[in] client Required open client for the selected DC; borrowed.
 * @param[in] zone_name Required nonempty zone name, such as "example.org" or
 *     "73.65.10.in-addr.arpa"; an optional final dot is accepted. Use "." to
 *     query the root zone when the server exposes it. See @ref dnsp_names.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_ZONE_NOT_FOUND for a missing zone,
 *     DNSP_ERROR_INVALID_ARGUMENT for an invalid name/client, or another
 *     allocation/RPC/server error.
 * @return An owned zone-property snapshot on success, NULL on failure.
 *     Release with dnsp_zone_free(). The result survives client close.
 *
 * This performs read-only network I/O. Use dnsp_zone_get_info() to access the
 * snapshot; repeat the query when fresh server state is needed.
 */
dnsp_zone *dnsp_zone_query(dnsp_client *client,
                           const char *zone_name,
                           dnsp_error *error);

/**
 * @brief Borrow the properties stored in a zone-query snapshot.
 *
 * @param[in] zone Required live snapshot returned by dnsp_zone_query().
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_INVALID_ARGUMENT when zone is NULL.
 * @return A shallow dnsp_zone_info view by value, or a zero-initialized view
 *     on failure. Its strings belong to zone, must not be modified/freed and
 *     remain valid until dnsp_zone_free(zone). Optional unavailable fields
 *     such as directory_partition or directory_dn may be NULL on success.
 *
 * No allocation, RPC or refresh is performed. Copying the structure does not
 * extend the lifetime of the borrowed strings.
 */
dnsp_zone_info dnsp_zone_get_info(const dnsp_zone *zone, dnsp_error *error);

/**
 * @brief Release one zone-property snapshot.
 *
 * @param[in] zone Owned result of dnsp_zone_query(), or NULL for no action.
 *     A non-NULL snapshot and all strings borrowed from it become invalid.
 *
 * Does not delete the server zone, affect zone-list snapshots or close the
 * client. No error output is needed. Do not release the same snapshot twice.
 */
void dnsp_zone_free(dnsp_zone *zone);

/**
 * @brief Create an AD-integrated primary zone, then configure dynamic updates.
 *
 * @param[in] client Required open client with permission to create/configure
 *     zones on the selected DC; borrowed.
 * @param[in] options Required creation description; name is a nonempty zone
 *     name using @ref dnsp_names conventions. scope accepts
 *     DNSP_ZONE_SCOPE_DOMAIN or DNSP_ZONE_SCOPE_FOREST; zero/UNKNOWN selects
 *     DOMAIN. update_mode accepts SECURE, DISABLED or UNSECURE from the
 *     DNSP_ZONE_UPDATES_* constants; zero/UNKNOWN selects SECURE. CUSTOM scope
 *     is not a creation option. The name determines forward/reverse direction.
 *     All inputs remain caller-owned and are borrowed only during this call.
 * @param[out] error Required writable overall status/diagnostic output.
 *     DNSP_OK means both steps succeeded. Validation/preflight errors occur
 *     before writes; DNSP_ERROR_ALREADY_EXISTS can report an existing zone.
 *     A failed configuration after creation reports
 *     DNSP_ERROR_PARTIAL_SUCCESS; an uncertain write reports
 *     DNSP_ERROR_OUTCOME_UNKNOWN. Consult each returned step as well.
 * @return A pointer-free report by value: create describes zone creation;
 *     configure_updates describes the subsequent update-mode configuration.
 *     It is returned even on failure and requires no release. Unattempted
 *     steps have state DNSP_STEP_NOT_STARTED.
 *
 * Performs server writes and may issue more than one RPC. Creates only a
 * primary AD-integrated zone, with aging disabled; no secondary/stub-zone
 * creation API is implied. The server supplies initial SOA/NS records; this
 * does not enable general SOA/NS editing. No zone snapshot is returned: use
 * dnsp_zone_query() to read back the resulting configuration.
 *
 * @warning The operation is not atomic. A zone created before a later failure
 *     is not deleted automatically. Reconcile server state before retrying.
 * @see dnsp_zone_create_result, dnsp_zone_delete
 */
dnsp_zone_create_result dnsp_zone_create(dnsp_client *client,
                                         const dnsp_zone_create_options *options,
                                         dnsp_error *error);

/**
 * @brief Delete an AD-integrated zone and all DNS data contained in it.
 *
 * @param[in] client Required open client with zone-deletion permission on
 *     the selected DC; borrowed.
 * @param[in] zone_name Required nonempty name of the zone to delete, with an
 *     optional final dot. This identifies the whole zone, not a record owner.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK means
 *     the server confirmed deletion. Relevant failures include
 *     DNSP_ERROR_ZONE_NOT_FOUND, DNSP_ERROR_ACCESS_DENIED and
 *     DNSP_ERROR_NOT_SUPPORTED for a non-AD-integrated zone. Invalid arguments,
 *     allocation and RPC errors are also possible; a lost write reply can
 *     produce DNSP_ERROR_OUTCOME_UNKNOWN.
 *
 * Queries zone properties before deletion. Non-AD-integrated zones, including
 * the root-hints cache, are not supported. Existing local snapshots remain
 * valid as memory objects but are not refreshed or marked as deleted.
 *
 * @warning Destructive server operation: no confirmation dialog, automatic
 *     backup or rollback is provided. Obtain user approval in the application
 *     before calling it; reconcile an uncertain outcome before retrying.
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

/**
 * @brief Validate and deep-copy a value into a new local resource record.
 *
 * @param[in] view Required complete value description. type selects the active
 *     data union member and must be A, AAAA, CNAME, MX, PTR, SRV, TXT, NS or
 *     SOA from the DNSP_TYPE_* constants, not DNSP_TYPE_ALL. ttl_seconds is
 *     the TTL in seconds, including zero if desired. Set the selected union
 *     member's required strings/arrays; irrelevant members are not read.
 *     A/AAAA require numeric addresses, not hostnames. Target names are
 *     absolute using @ref dnsp_names conventions. TXT contains 1..255 ordered
 *     parts, each 0..255 bytes; nonempty parts need data with no embedded NUL.
 *     Input strings and arrays remain caller-owned and are deep-copied.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_INVALID_ARGUMENT for malformed data,
 *     DNSP_ERROR_NOT_SUPPORTED for an unsupported type (including ALL), or
 *     DNSP_ERROR_NO_MEMORY when copying/allocating the record fails.
 * @return A new owned, mutable standalone record on success; NULL on failure.
 *     Release with dnsp_record_free(). It does not depend on the input view
 *     or any client/list lifetime.
 *
 * This is a local operation: no RPC is sent and no server record is created.
 * Address strings and DNS targets are normalized in the copy. A record value
 * contains neither its zone nor owner name; pass those to server operations.
 * NS/SOA can be represented locally but cannot currently be written to the DC.
 * @see dnsp_record_get, dnsp_record_set, dnsp_record_add
 */
dnsp_record *dnsp_record_create(const dnsp_record_view *view, dnsp_error *error);

/**
 * @brief Replace the entire value of a standalone local record.
 *
 * @param[in,out] record Required live, mutable record returned by
 *     dnsp_record_create(). It remains caller-owned. A const record borrowed
 *     from dnsp_record_list_get() is not eligible; do not cast away const.
 * @param[in] view Required replacement value; the same type/data validation
 *     and deep-copy rules as dnsp_record_create() apply. Input storage remains
 *     caller-owned. It may be a view obtained from this same record.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_INVALID_ARGUMENT for an invalid record/value,
 *     DNSP_ERROR_NOT_SUPPORTED for an unsupported type, or
 *     DNSP_ERROR_NO_MEMORY for allocation failure.
 *
 * No RPC is sent. The replacement is copied before old storage is released,
 * so a failed call preserves the old value and all its views. A successful
 * call invalidates every previous view of record, even when the new value is
 * equivalent; obtain a fresh view with dnsp_record_get(). The record handle
 * itself remains valid. Updating this local object never updates server DNS.
 */
void dnsp_record_set(dnsp_record *record,
                     const dnsp_record_view *view,
                     dnsp_error *error);

/**
 * @brief Borrow a complete value view of a standalone or list-owned record.
 *
 * @param[in] record Required live record, either a standalone object or the
 *     const entry returned by dnsp_record_list_get(). It is not modified.
 * @param[out] out_view Required writable destination, for example a stack
 *     variable. Receives the complete type, TTL and data on success; is
 *     zero-initialized on failure when non-NULL. Its prior contents need no
 *     initialization. This is a borrowed view, not an owning/deep copy.
 * @param[out] error Required writable status/diagnostic output. DNSP_OK on
 *     success; DNSP_ERROR_INVALID_ARGUMENT for NULL record or out_view.
 *
 * No allocation or RPC is performed. Strings and TXT arrays must not be
 * modified or freed. For a standalone record they remain valid until
 * dnsp_record_free() or a successful dnsp_record_set(); for a list entry,
 * until its enclosing dnsp_record_list_free(). Copying out_view alone does
 * not extend those lifetimes. To obtain an independent record, pass the
 * successful view to dnsp_record_create().
 */
void dnsp_record_get(const dnsp_record *record,
                     dnsp_record_view *out_view,
                     dnsp_error *error);

/**
 * @brief Release a standalone local resource record and its value storage.
 *
 * @param[in] record Owned mutable object returned by dnsp_record_create(),
 *     or NULL for no action. The object and all views borrowed from it become
 *     invalid. Do not pass an entry borrowed from dnsp_record_list_get();
 *     the enclosing list owns such entries and releases them together.
 *
 * Does not delete a server record or close a client. No error output is
 * needed. Do not release the same standalone object twice.
 */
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
