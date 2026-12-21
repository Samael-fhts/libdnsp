/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_DNSP_H
#define LIBDNSP_DNSP_H

/**
 * @file
 * @brief Synchronous DNS administration for Samba AD.
 * @see @ref dnsp_calls, @ref dnsp_memory, @ref dnsp_errors, @ref dnsp_comparison
 */

/**
 * @mainpage libdnsp C API
 *
 * libdnsp manages DNS on Samba AD domain controllers (DCs) over MS-DNSP.
 * The public header `<libdnsp/dnsp.h>` supports C11 and C++ and exposes
 * no Samba or Qt types.
 *
 * | Group | Selected functions |
 * |-------|--------------------|
 * | @ref dnsp_client_api | dnsp_client_open(), dnsp_client_close() |
 * | @ref dnsp_zones_api | dnsp_zones_list(), dnsp_zone_query() |
 * | @ref dnsp_nodes_api | dnsp_nodes_list(), dnsp_node_list_get() |
 * | @ref dnsp_values_api | dnsp_record_create(), dnsp_record_set() |
 * | @ref dnsp_records_api | dnsp_records_list(), dnsp_record_add() |
 * | @ref dnsp_compound_api | dnsp_record_rename(), dnsp_address_ptr_create() |
 *
 * @section dnsp_calls Connections and RPC
 * All calls on a client, including dnsp_client_close(), must run on the
 * thread that opened it and must not overlap. A lost connection or a change
 * of identity requires a new client.
 *
 * RPCs block the calling thread and cannot be cancelled. The
 * @ref dnsp_client_options::request_timeout_ms "request timeout" applies
 * to each RPC, not to the entire operation. Accessors read local data
 * without allocating memory or contacting the DC.
 *
 * @section dnsp_memory Ownership and lifetime
 * - **Inputs** must remain valid and unchanged until the call returns.
 *   libdnsp copies any data it retains. Pointers are required unless
 *   marked optional.
 * - **Snapshots:** Zone snapshots and lists own their data, remain valid
 *   after dnsp_client_close() and do not reflect later server changes.
 * - **Views:** Borrowed strings, arrays, list entries and metadata are
 *   read-only. Freeing the owner or successfully replacing a record's value
 *   invalidates all views of that object. Copying a view does not extend
 *   its lifetime.
 * - **Cleanup:** The caller releases each list, zone snapshot and standalone
 *   record with its matching `dnsp_*_free()` function. All release functions,
 *   including dnsp_client_close(), accept `NULL`. Errors and step reports
 *   are self-contained values.
 *
 * @section dnsp_errors Status and diagnostics
 * Functions with a dnsp_error parameter require writable storage and
 * overwrite it on every call. `error.code` holds @ref DNSP_OK on success
 * or an error code from error.h on failure. The other fields provide
 * diagnostics. dnsp_status_name() returns the symbolic name of the code.
 *
 * - On failure, pointer results are `NULL` and output views are zeroed.
 * - An empty list is a successful result. Count functions return zero for
 *   both an empty list and `NULL`.
 * - List indices start at zero. Out-of-range indices and other invalid
 *   arguments result in @ref DNSP_ERROR_INVALID_ARGUMENT.
 *
 * @section dnsp_names Zones, owners and targets
 * DNS names are case-insensitive ASCII, with IDNA A-labels for international
 * names. Zone names accept an optional final dot. Returned zone names are
 * lowercase without a final dot, except for the root zone `.`.
 *
 * An **owner** is the node that holds a resource record (RR). Owner and
 * parent names are relative to the zone unless they end in the zone name
 * or a final dot. Examples for `example.org`:
 *
 * | Input | Interpretation |
 * |-------|----------------|
 * | `@`, `example.org` or `example.org.` | Zone apex |
 * | `www`, `www.example.org` or `www.example.org.` | Child `www` |
 * | `host.other` | Relative: `host.other.example.org.` |
 * | `host.other.` or `.` | Outside the zone; rejected |
 * | `www.example.org.example.org.` | Relative owner `www.example.org` |
 *
 * dnsp_nodes_list() returns zone-relative names. Input normalization strips
 * exactly one matching zone suffix. A relative name ending in the zone name
 * therefore requires the full absolute form shown in the last row.
 *
 * Samba treats a relative owner equal to the zone name as the apex.
 * libdnsp rejects `example.org.example.org.` with @ref DNSP_ERROR_NOT_SUPPORTED.
 *
 * **Targets** in CNAME, PTR, NS, MX, SRV and SOA records are always absolute:
 * `mail` means `mail.`, not `mail.example.org.`. Returned targets include
 * the final dot.
 *
 * @section dnsp_comparison Value comparison
 * The `*_equal()` functions compare field values and referenced data
 * without allocating memory or making RPC calls. Two `NULL` arguments
 * compare equal; a single `NULL` argument compares unequal.
 *
 * dnsp_name_equal() ignores ASCII case and the optional final dot.
 * IP addresses compare by numeric value.
 *
 * @section dnsp_writes Server writes
 * Record writes support A, AAAA, CNAME, MX, PTR, SRV and TXT. Attempts to
 * write NS or SOA records fail locally with @ref DNSP_ERROR_NOT_SUPPORTED.
 *
 * Writes accept standalone records and list entries without modifying them.
 * Zone and owner names are separate from the record value. Address changes
 * do not propagate to aliases or existing PTRs.
 *
 * Zone creation, record moves and address/PTR creation are non-atomic.
 * The result includes a dnsp_step_result for each write, even on failure.
 * The second write starts only after the DC confirms the first. Preliminary
 * checks do not lock the data. A failed check leaves both steps at
 * @ref DNSP_STEP_NOT_STARTED.
 *
 * @warning libdnsp does not retry or roll back writes.
 * @ref DNSP_ERROR_PARTIAL_SUCCESS means the first write succeeded and the
 * second failed. @ref DNSP_ERROR_OUTCOME_UNKNOWN means the DC may have
 * applied a write despite an RPC failure. In either case, a safe retry
 * requires a fresh read of the affected data.
 */

#include <stdbool.h>

#include <libdnsp/error.h>
#include <libdnsp/types.h>

#ifdef __cplusplus
extern "C" {
#endif



/* Diagnostics. */

/**
 * @param[in] status Library status code.
 * @return The symbolic name as a static string, or `DNSP_ERROR_UNKNOWN` for an unknown code.
 */
const char *dnsp_status_name(dnsp_status status);



/**
 * @brief Compares DNS names without expanding relative names.
 *
 * Comparison ignores ASCII case and the optional final dot. The root is
 * `.`. Invalid names, including the owner alias `@`, compare unequal.
 *
 * @param[in] a First DNS name.
 * @param[in] b Second DNS name.
 * @return `true` for equivalent names or two `NULL` pointers.
 */
bool dnsp_name_equal(const char *a, const char *b);



/**
 * @defgroup dnsp_client_api Connections
 * @{
 */

/**
 * @brief Opens an authenticated, encrypted DNS RPC connection to one DC.
 *
 * Authentication requires an explicit choice of Kerberos or NTLM.
 * Anonymous access and fallback from Kerberos to NTLM are disabled.
 *
 * Kerberos requires a valid ticket for the selected cache's principal.
 * A missing cache, an empty cache or tickets valid only in the future
 * cause @ref DNSP_ERROR_AUTHENTICATION. An expired ticket with no valid
 * alternative causes @ref DNSP_ERROR_CREDENTIALS_EXPIRED.
 *
 * Each client loads its own Samba settings without replacing the process
 * configuration. A missing `smb.conf` selects the defaults; an unreadable
 * or malformed file causes the call to fail.
 *
 * @param[in] options Server, credentials and timeouts.
 * @param[out] error Connection status. Kerberos errors retain their native code.
 * @return A client bound to the @ref dnsp_calls "calling thread".
 */
dnsp_client *dnsp_client_open(const dnsp_client_options *options,
                              dnsp_error *error);

/**
 * @brief Closes the connection and releases the client.
 * @param[in] client Connection from dnsp_client_open().
 */
void dnsp_client_close(dnsp_client *client);

/** @} */



/**
 * @defgroup dnsp_zones_api Zones
 * @{
 */

/**
 * @brief Lists forward and reverse zones on the DC.
 * @param[in] client Connection to the DC.
 * @param[out] error @ref dnsp_errors "Call status".
 * @return A list of zone summaries.
 */
dnsp_zone_list *dnsp_zones_list(dnsp_client *client, dnsp_error *error);

/**
 * @param[in] zones Result of dnsp_zones_list().
 * @return Number of zones, or zero for `NULL`.
 */
size_t dnsp_zone_list_count(const dnsp_zone_list *zones);

/**
 * @param[in] zones Result of dnsp_zones_list().
 * @param[in] index Position in the list.
 * @param[out] error @ref dnsp_errors "Call status".
 * @return A zone summary with `directory_dn` set to `NULL`.
 */
dnsp_zone_info dnsp_zone_list_get(const dnsp_zone_list *zones,
                                  size_t index,
                                  dnsp_error *error);

/**
 * @brief Releases a list of zone summaries.
 * @param[in] zones Result of dnsp_zones_list().
 */
void dnsp_zone_list_free(dnsp_zone_list *zones);

/**
 * @brief Reads a zone's settings in one ZoneInfo RPC.
 *
 * dnsp_zone_get_info() and dnsp_zone_get_properties() read the same snapshot.
 *
 * @param[in] client Connection to the DC hosting the zone.
 * @param[in] zone_name Forward or reverse @ref dnsp_names "zone name", or `.` for the root.
 * @param[out] error @ref DNSP_ERROR_ZONE_NOT_FOUND if the zone is absent.
 * @return A zone snapshot.
 */
dnsp_zone *dnsp_zone_query(dnsp_client *client,
                           const char *zone_name,
                           dnsp_error *error);

/**
 * @brief Returns the zone's identity, update policy and state.
 * @param[in] zone Snapshot from dnsp_zone_query().
 * @param[out] error @ref dnsp_errors "Call status".
 * @return Basic settings. The partition name and directory DN may be `NULL`.
 */
dnsp_zone_info dnsp_zone_get_info(const dnsp_zone *zone, dnsp_error *error);

/**
 * @brief Compares all fields of two zone information views.
 *
 * Zone and partition names follow dnsp_name_equal(). Directory DNs compare
 * byte for byte, without LDAP normalization. A missing value differs from
 * a present one.
 *
 * A list summary can differ from a detailed query for the same zone:
 * it omits the DN and derives the update policy from enumeration flags.
 *
 * @param[in] a First zone information view.
 * @param[in] b Second zone information view.
 * @return `true` if all fields match.
 */
bool dnsp_zone_info_equal(const dnsp_zone_info *a,
                          const dnsp_zone_info *b);

/**
 * @brief Returns server status and settings for aging, transfers, forwarding and storage.
 * @param[in] zone Snapshot from dnsp_zone_query().
 * @param[out] error @ref dnsp_errors "Call status".
 * @return Read-only properties owned by @p zone.
 */
const dnsp_zone_properties *dnsp_zone_get_properties(const dnsp_zone *zone,
                                                      dnsp_error *error);

/**
 * @brief Compares all zone properties, including server status.
 *
 * Address lists must match in length, order and numeric address values.
 * Zone file names compare byte for byte. Transfer timestamps and background
 * loading state can change independently of zone configuration.
 *
 * @param[in] a First property snapshot.
 * @param[in] b Second property snapshot.
 * @return `true` if all properties match.
 */
bool dnsp_zone_properties_equal(const dnsp_zone_properties *a,
                                const dnsp_zone_properties *b);

/**
 * @brief Releases a zone snapshot.
 * @param[in] zone Result of dnsp_zone_query().
 */
void dnsp_zone_free(dnsp_zone *zone);

/**
 * @brief Creates an AD-integrated primary zone, then sets its dynamic update policy.
 *
 * The server supplies the initial SOA and NS records. Aging starts disabled.
 * If the policy change fails, the zone remains. dnsp_zone_query() reports
 * the effective policy.
 *
 * @param[in] client Connection with permission to create and configure zones.
 * @param[in] options Zone name, directory partition scope and update policy.
 * @param[out] error @ref dnsp_writes "Overall status", including
 *     @ref DNSP_ERROR_ALREADY_EXISTS for an existing zone.
 * @return Separate results for creation and policy configuration.
 */
dnsp_zone_create_result dnsp_zone_create(dnsp_client *client,
                                         const dnsp_zone_create_options *options,
                                         dnsp_error *error);

/**
 * @brief Deletes an AD-integrated zone.
 *
 * libdnsp queries the zone first and rejects non-AD zones and both cache
 * types (`CACHE` and `SECONDARY_CACHE`), including AD-integrated caches.
 * This protects root hints while allowing deletion of an AD-integrated
 * primary root zone named `.`.
 *
 * @warning Deletion removes all DNS data in the zone. The application is
 * responsible for confirming the zone name with the user.
 *
 * @param[in] client Connection with permission to delete the zone.
 * @param[in] zone_name Zone to delete.
 * @param[out] error @ref DNSP_ERROR_NOT_SUPPORTED for an ineligible zone.
 */
void dnsp_zone_delete(dnsp_client *client,
                      const char *zone_name,
                      dnsp_error *error);

/** @} */



/**
 * @defgroup dnsp_nodes_api Tree navigation
 * @{
 */

/**
 * @brief Lists the immediate children of a DNS node.
 *
 * A node may have children but no records of its own. Samba omits records
 * for branches, so libdnsp makes one extra RPC per branch to count them.
 * Counts may therefore reflect different points in time.
 *
 * The count includes types that Samba can decode but libdnsp cannot convert.
 * If Samba cannot decode the reply, enumeration fails.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Zone containing the parent.
 * @param[in] parent_name @ref dnsp_names "Parent name", or `@` for the apex.
 * @param[out] error @ref DNSP_ERROR_NODE_NOT_FOUND if the parent is absent.
 * @return A list of children, empty for an existing leaf.
 * @see dnsp_records_list()
 */
dnsp_node_list *dnsp_nodes_list(dnsp_client *client,
                                const char *zone_name,
                                const char *parent_name,
                                dnsp_error *error);

/**
 * @param[in] nodes Result of dnsp_nodes_list().
 * @return Number of immediate children, or zero for `NULL`.
 */
size_t dnsp_node_list_count(const dnsp_node_list *nodes);

/**
 * @param[in] nodes Result of dnsp_nodes_list().
 * @param[in] index Position in the list.
 * @param[out] error @ref dnsp_errors "Call status".
 * @return The child's zone-relative name, record count and immediate child count.
 */
dnsp_node_info dnsp_node_list_get(const dnsp_node_list *nodes,
                                  size_t index,
                                  dnsp_error *error);

/**
 * @brief Compares zone-relative DNS names, record counts and child counts.
 *
 * Equal counts do not imply identical records or descendants.
 *
 * @param[in] a First node view.
 * @param[in] b Second node view.
 * @return `true` if the names and both counts match.
 */
bool dnsp_node_info_equal(const dnsp_node_info *a,
                          const dnsp_node_info *b);

/**
 * @brief Releases a list of child nodes.
 * @param[in] nodes Result of dnsp_nodes_list().
 */
void dnsp_node_list_free(dnsp_node_list *nodes);

/** @} */



/**
 * @defgroup dnsp_values_api Local record values
 * @{
 */

/**
 * @brief Creates a mutable record from a value or a borrowed view.
 *
 * libdnsp validates and deep-copies the data, normalizing addresses and
 * DNS targets. The copy has no server metadata.
 *
 * @param[in] view Record type, TTL and matching data.
 * @param[out] error @ref DNSP_ERROR_INVALID_ARGUMENT for malformed data or
 *     @ref DNSP_ERROR_NOT_SUPPORTED for an unsupported type, including
 *     @ref DNSP_TYPE_ALL.
 * @return A standalone record.
 */
dnsp_record *dnsp_record_create(const dnsp_record_view *view, dnsp_error *error);

/**
 * @brief Replaces the entire value of a standalone record.
 *
 * The replacement can be a view of the same record. Success invalidates
 * previous views and clears metadata. Failure preserves the value, its views
 * and metadata.
 *
 * @param[in,out] record Mutable record from dnsp_record_create().
 * @param[in] view New value, validated and copied as in dnsp_record_create().
 * @param[out] error @ref DNSP_ERROR_INVALID_ARGUMENT for a list entry.
 */
void dnsp_record_set(dnsp_record *record,
                     const dnsp_record_view *view,
                     dnsp_error *error);

/**
 * @brief Reads a record's type, TTL and data.
 * @param[in] record Standalone record or list entry.
 * @param[out] out_view @ref dnsp_memory "Borrowed view" of the value.
 * @param[out] error @ref dnsp_errors "Call status".
 */
void dnsp_record_get(const dnsp_record *record,
                      dnsp_record_view *out_view,
                      dnsp_error *error);

/**
 * @brief Compares record type, RDATA and optionally the record TTL.
 *
 * Names and addresses follow the @ref dnsp_comparison "value comparison rules".
 * TXT parts must match in order, length and bytes.
 * The SOA minimum TTL is part of RDATA and always participates.
 *
 * @param[in] a First record view.
 * @param[in] b Second record view.
 * @param[in] compare_ttl `true` includes `ttl_seconds`; `false` ignores it
 *     as in RFC 2136 section 1.1.1.
 * @return `true` for matching values or two `NULL` pointers. A single `NULL`,
 *     malformed data or an unsupported type returns `false`.
 */
bool dnsp_record_view_equal(const dnsp_record_view *a,
                            const dnsp_record_view *b,
                            bool compare_ttl);

/**
 * @brief Returns the flags and timestamp observed on the server.
 * @param[in] record Standalone record or list entry.
 * @param[out] error @ref dnsp_errors "Call status".
 * @return Borrowed metadata. For local records the pointer is valid and
 *     `available == 0`.
 */
const dnsp_record_metadata *dnsp_record_get_metadata(const dnsp_record *record,
                                                     dnsp_error *error);

/**
 * @brief Compares record metadata.
 *
 * Two unavailable metadata values compare equal. When both are available,
 * the comparison includes the timestamp and all flag bits, including unknown bits.
 *
 * @param[in] a First metadata value.
 * @param[in] b Second metadata value.
 * @return `true` if availability and all applicable fields match.
 */
bool dnsp_record_metadata_equal(const dnsp_record_metadata *a,
                                const dnsp_record_metadata *b);

/**
 * @brief Releases a standalone record.
 * @param[in] record Result of dnsp_record_create().
 */
void dnsp_record_free(dnsp_record *record);

/** @} */



/**
 * @defgroup dnsp_records_api Records on the server
 * @{
 */

/**
 * @brief Reads records at one owner, excluding descendants.
 *
 * Reads return all matches or fail. An unsupported type in a decoded reply
 * results in @ref DNSP_ERROR_NOT_SUPPORTED. If Samba cannot decode the wire
 * type, it may report the same RPC status as for a malformed reply.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Zone to query.
 * @param[in] owner_name @ref dnsp_names "Record owner", or `@` for the apex.
 * @param[in] type One record type or @ref DNSP_TYPE_ALL.
 * @param[out] error @ref DNSP_ERROR_NODE_NOT_FOUND for a missing owner or
 *     @ref DNSP_ERROR_ZONE_NOT_FOUND for a missing zone.
 * @return A list of records, empty if the owner exists but no records match.
 */
dnsp_record_list *dnsp_records_list(dnsp_client *client,
                                    const char *zone_name,
                                    const char *owner_name,
                                    dnsp_record_type type,
                                    dnsp_error *error);

/**
 * @param[in] records Result of dnsp_records_list().
 * @return Number of matching records, or zero for `NULL`.
 */
size_t dnsp_record_list_count(const dnsp_record_list *records);

/**
 * @param[in] records Result of dnsp_records_list().
 * @param[in] index Position in the list.
 * @param[out] error @ref dnsp_errors "Call status".
 * @return A read-only record owned by @p records.
 * @see dnsp_record_get(), dnsp_record_create()
 */
const dnsp_record *dnsp_record_list_get(const dnsp_record_list *records,
                                        size_t index,
                                        dnsp_error *error);

/**
 * @brief Releases a record list and its entries.
 * @param[in] records Result of dnsp_records_list().
 */
void dnsp_record_list_free(dnsp_record_list *records);

/**
 * @brief Adds one record to an existing zone.
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Destination zone.
 * @param[in] owner_name @ref dnsp_names "Record owner".
 * @param[in] record Value to add, including its TTL.
 * @param[out] error @ref DNSP_ERROR_ALREADY_EXISTS for a duplicate or conflict.
 * @see @ref dnsp_writes, dnsp_address_ptr_create()
 */
void dnsp_record_add(dnsp_client *client,
                     const char *zone_name,
                     const char *owner_name,
                     const dnsp_record *record,
                     dnsp_error *error);

/**
 * @brief Replaces one record at the same owner in a single update RPC.
 *
 * The old value selects the record to remove. It is not a version check:
 * concurrent changes, including TTL changes, can still be overwritten.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Zone containing the record.
 * @param[in] owner_name Owner shared by both values.
 * @param[in] old_record Current value to match.
 * @param[in] new_record Replacement value and TTL.
 * @param[out] error @ref dnsp_writes "Write status".
 * @see dnsp_record_rename()
 */
void dnsp_record_update(dnsp_client *client,
                        const char *zone_name,
                        const char *owner_name,
                        const dnsp_record *old_record,
                        const dnsp_record *new_record,
                        dnsp_error *error);

/**
 * @brief Deletes one matching record.
 *
 * Removing the last record can cause the server to remove the node itself.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Zone containing the record.
 * @param[in] owner_name Owner of the record.
 * @param[in] record Value to remove.
 * @param[out] error @ref DNSP_ERROR_RECORD_NOT_FOUND if no record matches.
 */
void dnsp_record_delete(dnsp_client *client,
                        const char *zone_name,
                        const char *owner_name,
                        const dnsp_record *record,
                        dnsp_error *error);

/**
 * @brief Changes one record's TTL in a single update RPC.
 *
 * DNS requires the same TTL for all records in an RRset. This call targets
 * only the matching record.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] zone_name Zone containing the record.
 * @param[in] owner_name Owner of the record.
 * @param[in] record Record to match by type and data.
 * @param[in] ttl_seconds New TTL in seconds. Zero is sent as supplied, subject to server policy.
 * @param[out] error @ref dnsp_writes "Write status".
 */
void dnsp_record_update_ttl(dnsp_client *client,
                            const char *zone_name,
                            const char *owner_name,
                            const dnsp_record *record,
                            uint32_t ttl_seconds,
                            dnsp_error *error);

/** @} */



/**
 * @defgroup dnsp_compound_api Moving records and creating PTRs
 * @{
 */

/**
 * @brief Moves one record to another owner in the same zone.
 *
 * libdnsp checks the old owner for matching type and data, ignoring TTL.
 * It adds the supplied value and TTL at the new owner before deleting the
 * original. Other records and descendants stay in place.
 *
 * @warning If deletion fails, both owners may retain a copy.
 *
 * @param[in] client Connection to the zone's DC.
 * @param[in] request Record, current owner and destination owner.
 * @param[out] error @ref DNSP_ERROR_RECORD_NOT_FOUND if the initial read finds no match.
 * @return @ref dnsp_writes "Write results" for addition and deletion, in that order.
 */
dnsp_record_rename_result dnsp_record_rename(
    dnsp_client *client,
    const dnsp_record_rename_request *request,
    dnsp_error *error);

/**
 * @brief Adds an A or AAAA record, then creates its reverse PTR.
 *
 * Both zones must exist on the same DC. libdnsp checks them before writing.
 * It reverses IPv4 octets under `in-addr.arpa` or IPv6 nibbles under
 * `ip6.arpa`. Classless reverse delegations may require separate updates.
 * The PTR points to the address owner's absolute name and uses the same TTL.
 *
 * @warning If the PTR write fails, the address remains. libdnsp does not
 * replace a conflicting PTR.
 *
 * @param[in] client Connection with write access to both zones.
 * @param[in] request Address record, owner and optional reverse zone.
 * @param[out] error @ref DNSP_ERROR_ZONE_NOT_FOUND if no reverse zone matches.
 * @return @ref dnsp_writes "Write results" for the address and PTR, in that order.
 */
dnsp_address_ptr_result dnsp_address_ptr_create(
    dnsp_client *client,
    const dnsp_address_ptr_request *request,
    dnsp_error *error);

/** @} */



#ifdef __cplusplus
}
#endif

#endif /* LIBDNSP_DNSP_H */
