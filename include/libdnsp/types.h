/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_TYPES_H
#define LIBDNSP_TYPES_H

#include <stddef.h>
#include <stdint.h>

#include <libdnsp/error.h>

/**
 * @file
 * Draft public data model. Functions are declared in <libdnsp/dnsp.h>.
 * Complete opaque-object layouts are private and are not installed.
 *
 * Descriptions/options borrow their input pointers for the duration of a call.
 * The library copies retained data. Output views borrow strings/arrays from
 * a standalone object or a result, not from the client connection.
 */



typedef struct dnsp_client dnsp_client;
typedef struct dnsp_record dnsp_record;
typedef struct dnsp_zone dnsp_zone;
typedef struct dnsp_zone_list dnsp_zone_list;
typedef struct dnsp_node_list dnsp_node_list;
typedef struct dnsp_record_list dnsp_record_list;



/* Connection and authentication. */

typedef uint32_t dnsp_auth_type;
enum {
    DNSP_AUTH_KERBEROS = 1,
    DNSP_AUTH_NTLM = 2
};

typedef struct dnsp_kerberos_auth {
    /* Required explicit cache identifier, e.g. FILE:/path/to/cache.
     * dnsp_client_close frees the library-owned struct dnsp_client, not this
     * caller-owned dnsp_kerberos_auth description. The Kerberos credential
     * cache identified by ccache_name also remains owned by the application:
     * closing the client must not destroy that cache or remove its tickets.
     */
    const char *ccache_name;
} dnsp_kerberos_auth;

typedef struct dnsp_ntlm_auth {
    const char *username;
    const char *domain;

    /* Secret input: must not be included in diagnostics or logs. */
    const char *password;
} dnsp_ntlm_auth;

/** Connect/open input. No implicit Kerberos-to-NTLM fallback. */
typedef struct dnsp_client_options {
    const char *server;

    dnsp_auth_type auth_type;
    union {
        dnsp_kerberos_auth kerberos;
        dnsp_ntlm_auth ntlm;
    } auth;

    /* Milliseconds; zero selects 30000. Connect uses an event-loop deadline;
     * blocking DNS/GSS library work can delay observing it. request_timeout_ms
     * applies per RPC, not to the total duration of a compound operation.
     */
    uint32_t connect_timeout_ms;
    uint32_t request_timeout_ms;
} dnsp_client_options;



/* Zones and DNS-tree navigation. */

typedef uint32_t dnsp_zone_type;
enum {
    DNSP_ZONE_TYPE_UNKNOWN = 0,
    DNSP_ZONE_TYPE_PRIMARY = 1,
    DNSP_ZONE_TYPE_SECONDARY = 2,
    DNSP_ZONE_TYPE_STUB = 3,
    DNSP_ZONE_TYPE_FORWARDER = 4,
    DNSP_ZONE_TYPE_CACHE = 5,
    DNSP_ZONE_TYPE_SECONDARY_CACHE = 6
};

typedef uint32_t dnsp_zone_scope;
enum {
    DNSP_ZONE_SCOPE_UNKNOWN = 0,
    DNSP_ZONE_SCOPE_DOMAIN = 1,
    DNSP_ZONE_SCOPE_FOREST = 2,
    DNSP_ZONE_SCOPE_CUSTOM = 3
};

typedef uint32_t dnsp_zone_update_mode;
enum {
    DNSP_ZONE_UPDATES_UNKNOWN = 0,
    DNSP_ZONE_UPDATES_SECURE = 1,
    DNSP_ZONE_UPDATES_DISABLED = 2,
    DNSP_ZONE_UPDATES_UNSECURE = 3
};

/** Read-only zone view, borrowed from a zone or zone-list result.
 * Predicates are 0/1, not Samba bitmasks. Listing zone types does not promise
 * creation of secondary/stub/etc. zones.
 */
typedef struct dnsp_zone_info {
    const char *name;
    dnsp_zone_type type;
    dnsp_zone_scope scope;
    dnsp_zone_update_mode update_mode;

    /* Actual partition FQDN and zone DN; NULL when not available. */
    const char *directory_partition;
    const char *directory_dn;

    uint8_t is_reverse;
    uint8_t is_ds_integrated;
    uint8_t is_read_only;
    uint8_t is_paused;
    uint8_t is_shutdown;
} dnsp_zone_info;

/** Create a primary AD-integrated zone.
 * Defaults: domain scope, secure updates, aging disabled.
 * UNKNOWN (zero) scope/update mode selects the respective creation default.
 * Explicit creation scopes are DOMAIN/FOREST; CUSTOM is read-only metadata.
 * Direction follows the zone name (including in-addr.arpa/ip6.arpa).
 * DNS names use ASCII presentation; encode international names as IDNA A-labels.
 */
typedef struct dnsp_zone_create_options {
    const char *name;
    dnsp_zone_scope scope;
    dnsp_zone_update_mode update_mode;
} dnsp_zone_create_options;



/** A child-name view owned by a node-list result.
 * A tree node can have children without having records of its own.
 * Names are relative to the zone, not to the currently enumerated parent.
 * Predicates use 0/1. No separate empty-node creation is provided.
 */
typedef struct dnsp_node_info {
    const char *name;

    uint8_t has_records;
    uint8_t has_children;
} dnsp_node_info;



/* Resource record values. */

/* Type numbers follow DNS assignments. ALL is a read filter only. */
typedef uint16_t dnsp_record_type;
enum {
    DNSP_TYPE_ALL = 0,
    DNSP_TYPE_A = 1,
    DNSP_TYPE_NS = 2,
    DNSP_TYPE_CNAME = 5,
    DNSP_TYPE_SOA = 6,
    DNSP_TYPE_PTR = 12,
    DNSP_TYPE_MX = 15,
    DNSP_TYPE_TXT = 16,
    DNSP_TYPE_AAAA = 28,
    DNSP_TYPE_SRV = 33
};

/** Textual numeric address, not a hostname; shared by A and AAAA. */
typedef struct dnsp_ip_data {
    const char *address;
} dnsp_ip_data;

/** Shared by CNAME, PTR and NS (NS server writes are currently stubbed).
 * Target is absolute, with or without a trailing dot; never zone-expanded.
 */
typedef struct dnsp_name_data {
    const char *target;
} dnsp_name_data;

typedef struct dnsp_mx_data {
    uint16_t preference;

    const char *exchange;
} dnsp_mx_data;

typedef struct dnsp_srv_data {
    uint16_t priority;
    uint16_t weight;
    uint16_t port;

    const char *target;
} dnsp_srv_data;

/** One TXT character-string; length is in bytes, not Unicode characters.
 * Data is length-delimited, not necessarily NUL-terminated. Each part is at
 * most 255 bytes; 1..255 parts per RR. Embedded NUL is rejected because the
 * Samba conversion path represents each part as a C string.
 */
typedef struct dnsp_txt_string {
    const char *data;
    size_t length;
} dnsp_txt_string;

/** Ordered strings making up ONE TXT RR, not a list of TXT records. */
typedef struct dnsp_txt_data {
    size_t count;
    const dnsp_txt_string *strings;
} dnsp_txt_data;

/** SOA data; server writes are currently stubbed. Timers/TTL are in seconds.
 * Administrator is a DNS mailbox name, not a literal user@example.org address.
 */
typedef struct dnsp_soa_data {
    const char *primary_server;
    const char *administrator;

    uint32_t serial;
    uint32_t refresh_seconds;
    uint32_t retry_seconds;
    uint32_t expire_seconds;
    uint32_t minimum_ttl_seconds;
} dnsp_soa_data;

typedef union dnsp_record_data {
    dnsp_ip_data a;
    dnsp_ip_data aaaa;
    dnsp_name_data cname;
    dnsp_name_data ptr;
    dnsp_name_data ns;
    dnsp_mx_data mx;
    dnsp_srv_data srv;
    dnsp_txt_data txt;
    dnsp_soa_data soa;
} dnsp_record_data;

/** Complete non-owning RR view; type selects the union member.
 * Owner/zone are supplied separately to server operations. MX/SRV/SOA names
 * are absolute, just like dnsp_name_data.target. ttl_seconds is the RR TTL,
 * distinct from SOA's minimum_ttl_seconds.
 *
 * As create/set input, the view borrows caller-supplied strings and arrays;
 * the record deep-copies them. As get output, it borrows read-only data from
 * the source record, valid until its owner is freed or successfully replaced.
 * A failed set preserves the old value and its views; self-view set is allowed.
 * Copying this struct alone does not copy pointed-to data. The view itself
 * has no allocation/free function and does not extend the owner's lifetime.
 */
typedef struct dnsp_record_view {
    dnsp_record_type type;
    uint32_t ttl_seconds;

    dnsp_record_data data;
} dnsp_record_view;



/* Compound requests and their named write-step results. */

/** Create A/AAAA plus PTR. Both zones must exist on the selected DC.
 * reverse_zone_name == NULL requests most-specific existing zone selection.
 * Special classless delegations are not promised. PTR gets the address RR's
 * absolute owner as target and its TTL. No rollback on PTR failure.
 */
typedef struct dnsp_address_ptr_request {
    const char *zone_name;
    const char *owner_name;
    const dnsp_record *address_record;
    const char *reverse_zone_name;
} dnsp_address_ptr_request;

typedef struct dnsp_address_ptr_result {
    dnsp_step_result address; /**< Create the A/AAAA record. */
    dnsp_step_result ptr;     /**< Create the corresponding PTR record. */
} dnsp_address_ptr_result;



/** Rename ONE RR in one zone, not other RRs or a subtree. No PTR rewrite. */
typedef struct dnsp_record_rename_request {
    const char *zone_name;
    const char *old_owner_name;
    const char *new_owner_name;
    const dnsp_record *record;
} dnsp_record_rename_request;

typedef struct dnsp_record_rename_result {
    dnsp_step_result add_new;    /**< Add the RR under its new owner name. */
    dnsp_step_result delete_old; /**< Delete the RR under its old owner name. */
} dnsp_record_rename_result;



/** Zone creation and configuration may be separate RPC writes. */
typedef struct dnsp_zone_create_result {
    dnsp_step_result create;            /**< Create the AD-integrated zone. */
    dnsp_step_result configure_updates; /**< Set its dynamic-update mode. */
} dnsp_zone_create_result;

#endif /* LIBDNSP_TYPES_H */
