/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_TYPES_H
#define LIBDNSP_TYPES_H

#include <stddef.h>
#include <stdint.h>

#include <libdnsp/error.h>

/**
 * @file
 * Public data model. Functions are declared in <libdnsp/dnsp.h>.
 * Complete opaque-object layouts are private and are not installed.
 *
 * Descriptions/options borrow their input pointers for the duration of a call.
 * The library copies retained data. Output views borrow strings/arrays from
 * a standalone object or a result, not from the client connection.
 */



/**
 * @brief Opaque authenticated connection to one DNS server.
 *
 * Obtain with dnsp_client_open() and release with dnsp_client_close().
 * Create, use and close the connection in the same thread, without overlapping
 * calls. The private layout is not needed to use any public operation.
 */
typedef struct dnsp_client dnsp_client;

/**
 * @brief Opaque value of one resource record, without its owner or zone name.
 *
 * A standalone record from dnsp_record_create() is mutable and owned by the
 * caller. An entry from dnsp_record_list_get() is read-only and owned by its
 * list. Inspect either kind with dnsp_record_get(); release only standalone
 * records with dnsp_record_free().
 */
typedef struct dnsp_record dnsp_record;

/**
 * @brief Opaque, independently owned snapshot of one zone's properties.
 *
 * Obtain with dnsp_zone_query(), inspect with dnsp_zone_get_info() and
 * dnsp_zone_get_properties(), then release with dnsp_zone_free().
 * Closing the client does not invalidate this snapshot.
 * Releasing it does not delete the server zone.
 */
typedef struct dnsp_zone dnsp_zone;

/**
 * @brief Opaque, independently owned list of zone summaries.
 *
 * Obtain with dnsp_zones_list(). Use dnsp_zone_list_count() and
 * dnsp_zone_list_get() to inspect it, then dnsp_zone_list_free() to release it.
 * Entry views borrow storage from this list, not from the client connection.
 */
typedef struct dnsp_zone_list dnsp_zone_list;

/**
 * @brief Opaque snapshot of the immediate children of one DNS-tree node.
 *
 * Obtain with dnsp_nodes_list(). Use dnsp_node_list_count() and
 * dnsp_node_list_get() to inspect it, then dnsp_node_list_free() to release it.
 * The list survives client close; its borrowed names expire with the list.
 */
typedef struct dnsp_node_list dnsp_node_list;

/**
 * @brief Opaque snapshot of one owner's resource records.
 *
 * Obtain with dnsp_records_list(). Use dnsp_record_list_count() and
 * dnsp_record_list_get() to access read-only entries, then
 * dnsp_record_list_free() to release the list and its entries together.
 * The list survives client close. Do not allocate it by value or access fields.
 */
typedef struct dnsp_record_list dnsp_record_list;



/* Connection and authentication. */

/** Authentication selector for dnsp_client_options; zero is not a valid method. */
typedef uint32_t dnsp_auth_type;

/** Supported authentication methods; the caller must select one explicitly. */
enum {
    DNSP_AUTH_KERBEROS = 1, /**< Kerberos using an explicit credential cache. */
    DNSP_AUTH_NTLM = 2      /**< NTLM using the supplied username, domain and password. */
};

/** Caller-owned Kerberos authentication description for dnsp_client_open(). */
typedef struct dnsp_kerberos_auth {
    /** Required explicit cache identifier, e.g. FILE:/path/to/cache.
     * dnsp_client_close frees the library-owned struct dnsp_client, not this
     * caller-owned dnsp_kerberos_auth description. The Kerberos credential
     * cache identified by ccache_name also remains owned by the application:
     * closing the client must not destroy that cache or remove its tickets.
     */
    const char *ccache_name;
} dnsp_kerberos_auth;

/** Caller-owned NTLM authentication description; strings are borrowed during open. */
typedef struct dnsp_ntlm_auth {
    const char *username; /**< Required nonempty account name. */
    const char *domain;   /**< Account domain; NULL selects an empty domain. */

    /** Required password; may be empty. Never include it in diagnostics or logs. */
    const char *password;
} dnsp_ntlm_auth;

/** Connect/open input. No implicit Kerberos-to-NTLM fallback. */
typedef struct dnsp_client_options {
    /** Required DC hostname or address, not an RPC binding or URL.
     * Prefer its DNS hostname for Kerberos service identification.
     */
    const char *server;

    dnsp_auth_type auth_type; /**< Required method selecting the active auth member. */
    union {
        dnsp_kerberos_auth kerberos; /**< Parameters for DNSP_AUTH_KERBEROS. */
        dnsp_ntlm_auth ntlm;         /**< Parameters for DNSP_AUTH_NTLM. */
    } auth; /**< Caller-owned parameters for exactly the selected authentication method. */

    /** Connection deadline in milliseconds; zero selects 30000.
     * Blocking DNS/GSS library work can delay observing this deadline.
     */
    uint32_t connect_timeout_ms;

    /** Timeout per RPC in milliseconds; zero selects 30000.
     * This is not a total deadline for a multi-step compound operation.
     */
    uint32_t request_timeout_ms;
} dnsp_client_options;



/* Zones and DNS-tree navigation. */

/** Zone classification returned by the server, not a zone-creation capability. */
typedef uint32_t dnsp_zone_type;

/** Reported zone types; creation through this API supports primary AD-integrated zones. */
enum {
    DNSP_ZONE_TYPE_UNKNOWN = 0,        /**< Unrecognized or unavailable zone type. */
    DNSP_ZONE_TYPE_PRIMARY = 1,        /**< Primary zone. */
    DNSP_ZONE_TYPE_SECONDARY = 2,      /**< Secondary zone. */
    DNSP_ZONE_TYPE_STUB = 3,           /**< Stub zone. */
    DNSP_ZONE_TYPE_FORWARDER = 4,      /**< Forwarder zone. */
    DNSP_ZONE_TYPE_CACHE = 5,          /**< Cache/root-hints zone. */
    DNSP_ZONE_TYPE_SECONDARY_CACHE = 6 /**< Secondary-cache zone. */
};

/** AD directory-partition scope of a zone. */
typedef uint32_t dnsp_zone_scope;

/** Reported partition scopes and the supported zone-creation scope selectors. */
enum {
    DNSP_ZONE_SCOPE_UNKNOWN = 0, /**< Unavailable scope; selects DOMAIN when creating. */
    DNSP_ZONE_SCOPE_DOMAIN = 1,  /**< Default domain DNS directory partition. */
    DNSP_ZONE_SCOPE_FOREST = 2,  /**< Default forest DNS directory partition. */
    DNSP_ZONE_SCOPE_CUSTOM = 3   /**< Other reported partition; not a creation selector. */
};

/** Zone policy for accepting DNS dynamic updates, not an update protocol API. */
typedef uint32_t dnsp_zone_update_mode;

/** Reported update policies and the selectors accepted when creating a zone. */
enum {
    DNSP_ZONE_UPDATES_UNKNOWN = 0,  /**< Unavailable policy; selects SECURE when creating. */
    DNSP_ZONE_UPDATES_SECURE = 1,   /**< Allow secure dynamic updates only. */
    DNSP_ZONE_UPDATES_DISABLED = 2, /**< Do not allow dynamic updates. */
    DNSP_ZONE_UPDATES_UNSECURE = 3  /**< Allow nonsecure as well as secure dynamic updates. */
};

/** Read-only zone view, borrowed from a zone or zone-list result.
 * Predicates are 0/1, not Samba bitmasks. Listing zone types does not promise
 * creation of secondary/stub/etc. zones.
 */
typedef struct dnsp_zone_info {
    const char *name;                   /**< Borrowed lowercase name without a final dot, or ".". */
    dnsp_zone_type type;                /**< Reported zone classification. */
    dnsp_zone_scope scope;              /**< Reported AD partition scope, or UNKNOWN. */
    dnsp_zone_update_mode update_mode;  /**< Dynamic-update policy; query for detailed properties. */

    /** Borrowed actual directory-partition FQDN, or NULL when unavailable. */
    const char *directory_partition;

    /** Borrowed zone distinguished name, or NULL; absent from list summaries. */
    const char *directory_dn;

    uint8_t is_reverse;       /**< 1 for a reverse zone, 0 otherwise. */
    uint8_t is_ds_integrated; /**< 1 when reported as AD-integrated, 0 otherwise. */
    uint8_t is_read_only;     /**< 1 when reported as read-only, 0 otherwise. */
    uint8_t is_paused;        /**< 1 when reported as paused, 0 otherwise. */
    uint8_t is_shutdown;      /**< 1 when reported as shut down, 0 otherwise. */
} dnsp_zone_info;

/** Borrowed, ordered list of numeric IPv4/IPv6 address strings.
 * Both the array and strings belong to the enclosing zone snapshot.
 * A NULL RPC list and an empty RPC list both become count == 0, addresses == NULL.
 * These are IP addresses, not socket endpoints; ports and scope IDs are not exposed.
 */
typedef struct dnsp_address_list {
    size_t count;                  /**< Number of addresses, possibly zero. */
    const char *const *addresses;   /**< Read-only array of count NUL-terminated addresses, or NULL. */
} dnsp_address_list;

/** Reported zone-transfer policy; does not enable zone transfers through this API. */
typedef uint32_t dnsp_zone_transfer_policy;

/** Normalized transfer policies, independent of Samba enumeration values. */
enum {
    DNSP_ZONE_TRANSFER_UNKNOWN = 0,   /**< Unrecognized server policy. */
    DNSP_ZONE_TRANSFER_ANY = 1,       /**< Transfer requests from any server are allowed. */
    DNSP_ZONE_TRANSFER_NS_ONLY = 2,   /**< Only servers listed in the zone's NS records. */
    DNSP_ZONE_TRANSFER_LIST_ONLY = 3, /**< Only servers in the secondaries address list. */
    DNSP_ZONE_TRANSFER_DISABLED = 4   /**< No zone transfers are allowed. */
};

/** Reported policy for notifying secondary servers of zone changes. */
typedef uint32_t dnsp_zone_notify_policy;

/** Normalized notification policies, independent of Samba enumeration values. */
enum {
    DNSP_ZONE_NOTIFY_UNKNOWN = 0,         /**< Unrecognized server policy. */
    DNSP_ZONE_NOTIFY_DISABLED = 1,        /**< Notifications disabled. */
    DNSP_ZONE_NOTIFY_ALL_SECONDARIES = 2, /**< Notify all secondary servers. */
    DNSP_ZONE_NOTIFY_LIST_ONLY = 3        /**< Notify only the notify_servers list. */
};

/** Known bits of dnsp_zone_properties.directory_partition_flags.
 * Values follow MS-DNSP DNS_RPC_DP_FLAGS; unknown server bits are retained.
 */
enum {
    DNSP_DP_AUTOCREATED = 0x00000001,    /**< Automatically created partition. */
    DNSP_DP_LEGACY = 0x00000002,         /**< Legacy DNS storage. */
    DNSP_DP_DOMAIN_DEFAULT = 0x00000004, /**< Default domain DNS partition. */
    DNSP_DP_FOREST_DEFAULT = 0x00000008, /**< Default forest DNS partition. */
    DNSP_DP_ENLISTED = 0x00000010,       /**< Server enlisted in the partition. */
    DNSP_DP_DELETED = 0x00000020         /**< Partition marked for deletion. */
};

/** Read-only aging/scavenging parameters; no aging configuration API is implied. */
typedef struct dnsp_zone_aging {
    uint8_t enabled;                        /**< 0/1 server-reported aging state. */
    uint32_t no_refresh_interval_hours;     /**< Interval before a record timestamp may be refreshed. */
    uint32_t refresh_interval_hours;        /**< Refresh interval before records become eligible for scavenging. */
    uint32_t available_for_scavenge_time_hours; /**< Raw dwAvailForScavengeTime, in hours; no epoch conversion. */

    dnsp_address_list scavenge_servers;     /**< Servers allowed to scavenge; empty means unrestricted. */
} dnsp_zone_aging;

/** Read-only zone-transfer sources, destinations and notification policy. */
typedef struct dnsp_zone_transfer {
    dnsp_zone_transfer_policy policy;       /**< Normalized secondary-security policy. */
    dnsp_zone_notify_policy notify_policy;  /**< Normalized change-notification policy. */

    dnsp_address_list masters;              /**< Reported upstream/master addresses. */
    dnsp_address_list secondaries;          /**< Addresses permitted by LIST_ONLY transfer policy. */
    dnsp_address_list notify_servers;       /**< Addresses selected by LIST_ONLY notification policy. */
    dnsp_address_list local_masters;        /**< Local override of the directory's master list. */
} dnsp_zone_transfer;

/** Read-only forwarder-zone parameters; meaningful for forwarder zones only. */
typedef struct dnsp_zone_forwarding {
    uint32_t timeout_seconds; /**< Wait for a forwarded query before fallback. */
    uint8_t is_slave;         /**< 0/1: do not fall back to recursion after forwarders fail. */
} dnsp_zone_forwarding;

/** Zone storage and legacy-lookup flags as reported by the server. */
typedef struct dnsp_zone_storage {
    const char *data_file; /**< Borrowed zone-file name, or NULL when not file-backed. */

    uint8_t is_auto_created; /**< 0/1: zone automatically created by the DNS server. */
    uint8_t uses_wins;       /**< 0/1: WINS lookup enabled. */
    uint8_t uses_nbstat;     /**< 0/1: WINS-R/NetBIOS reverse lookup enabled. */
} dnsp_zone_storage;

/** Additional read-only server state.
 * Transfer times are unconverted MS-DNSP DWORD values, not time_t. They can be
 * zero/not applicable, for example on a primary zone. Do not treat them as
 * resource-record aging timestamps or infer that a transfer API is supported.
 */
typedef struct dnsp_zone_status {
    uint32_t last_successful_soa_check; /**< Raw dwLastSuccessfulSoaCheck. */
    uint32_t last_successful_transfer;  /**< Raw dwLastSuccessfulXfr. */
    uint32_t last_transfer_attempt;     /**< Raw dwLastXfrAttempt. */
    uint32_t last_transfer_result;      /**< Raw server/Win32 status dwLastXfrResult; zero means success. */

    uint8_t is_queued_for_background_load; /**< 0/1: queued for background loading. */
    uint8_t is_background_loading;         /**< 0/1: background loading in progress. */
} dnsp_zone_status;

/** Additional properties from the same ZoneInfo response as dnsp_zone_info.
 * Obtain with dnsp_zone_get_properties(). This is a borrowed snapshot, not an
 * input for configuring the zone. All pointers expire with dnsp_zone_free().
 * Fields not applicable to the reported zone type retain the server's values.
 */
typedef struct dnsp_zone_properties {
    uint32_t rpc_structure_version;     /**< Server's ZoneInfo structure version, not its Samba version. */
    uint32_t directory_partition_flags; /**< Raw DNS_RPC_DP_FLAGS, including unknown bits. */

    dnsp_zone_aging aging;             /**< Aging/scavenging properties. */
    dnsp_zone_transfer transfer;       /**< Transfers and notifications. */
    dnsp_zone_forwarding forwarding;   /**< Forwarder parameters. */
    dnsp_zone_storage storage;         /**< Storage and legacy-lookup properties. */
    dnsp_zone_status status;           /**< Loading/transfer state. */
} dnsp_zone_properties;

/** Create a primary AD-integrated zone.
 * Defaults: domain scope, secure updates, aging disabled.
 * UNKNOWN (zero) scope/update mode selects the respective creation default.
 * Explicit creation scopes are DOMAIN/FOREST; CUSTOM is read-only metadata.
 * Direction follows the zone name (including in-addr.arpa/ip6.arpa).
 * DNS names use ASCII presentation; encode international names as IDNA A-labels.
 */
typedef struct dnsp_zone_create_options {
    const char *name;                  /**< Required zone name; suffix determines forward/reverse direction. */
    dnsp_zone_scope scope;             /**< DOMAIN or FOREST; UNKNOWN selects DOMAIN. */
    dnsp_zone_update_mode update_mode; /**< Update policy; UNKNOWN selects SECURE. */
} dnsp_zone_create_options;



/** A child-name view owned by a node-list result.
 * A tree node can have children without having records of its own.
 * Names are relative to the zone, not to the currently enumerated parent.
 * Counts describe the selected authoritative-data view, not a recursive total.
 * No separate empty-node creation is provided.
 */
typedef struct dnsp_node_info {
    /** Borrowed name relative to the whole zone, e.g. "_ldap._tcp". */
    const char *name;

    uint32_t record_count; /**< Number of the node's own returned resource records. */
    uint32_t child_count;  /**< Server-reported number of immediate child nodes. */
} dnsp_node_info;



/* Resource record values. */

/** DNS resource-record type number. DNSP_TYPE_ALL is a read filter only. */
typedef uint16_t dnsp_record_type;

/** Supported RR types; values follow the DNS type-number assignments. */
enum {
    DNSP_TYPE_ALL = 0,   /**< Read all returned types; not a valid local RR type. */
    DNSP_TYPE_A = 1,     /**< IPv4 address. */
    DNSP_TYPE_NS = 2,    /**< Name server; server editing is not supported. */
    DNSP_TYPE_CNAME = 5, /**< Canonical-name alias. */
    DNSP_TYPE_SOA = 6,   /**< Start of authority; server editing is not supported. */
    DNSP_TYPE_PTR = 12,  /**< Domain-name pointer, commonly used for reverse DNS. */
    DNSP_TYPE_MX = 15,   /**< Mail exchanger and preference. */
    DNSP_TYPE_TXT = 16,  /**< One RR containing ordered character-string parts. */
    DNSP_TYPE_AAAA = 28, /**< IPv6 address. */
    DNSP_TYPE_SRV = 33   /**< Service location, priority, weight and port. */
};

/** Textual numeric address, not a hostname; shared by A and AAAA. */
typedef struct dnsp_ip_data {
    /** Required NUL-terminated numeric address; family follows the RR type.
     * Hostnames are not accepted. Output uses normalized address text.
     */
    const char *address;
} dnsp_ip_data;

/** Shared by CNAME, PTR and NS (NS server writes are currently stubbed).
 * Target is absolute, with or without a trailing dot; never zone-expanded.
 */
typedef struct dnsp_name_data {
    /** Required absolute DNS target; output includes its final dot.
     * Input accepts an optional final dot and is never expanded with the zone.
     */
    const char *target;
} dnsp_name_data;

/** MX data: preference and an absolute mail-exchanger name. */
typedef struct dnsp_mx_data {
    uint16_t preference; /**< Preference value; lower numbers are preferred. */

    /** Required absolute exchanger name; follows dnsp_name_data target rules. */
    const char *exchange;
} dnsp_mx_data;

/** SRV data: selection parameters, service port and an absolute target name. */
typedef struct dnsp_srv_data {
    uint16_t priority; /**< Priority value; lower numbers are preferred. */
    uint16_t weight;   /**< Relative selection weight among records of equal priority. */
    uint16_t port;     /**< Numeric service port, not a service-name lookup. */

    /** Required absolute target name; follows dnsp_name_data target rules. */
    const char *target;
} dnsp_srv_data;

/** One TXT character-string; length is in bytes, not Unicode characters.
 * Data is length-delimited, not necessarily NUL-terminated. Each part is at
 * most 255 bytes; 1..255 parts per RR. Embedded NUL is rejected because the
 * Samba conversion path represents each part as a C string.
 */
typedef struct dnsp_txt_string {
    /** Bytes of this part; input may be NULL only when length is zero.
     * No NUL terminator is required and the bytes need not be UTF-8.
     */
    const char *data;
    size_t length; /**< Number of bytes to read from data, from 0 through 255. */
} dnsp_txt_string;

/** Ordered strings making up ONE TXT RR, not a list of TXT records. */
typedef struct dnsp_txt_data {
    size_t count;                   /**< Number of parts in this RR, from 1 through 255. */
    const dnsp_txt_string *strings; /**< Required array of count parts, in their original order. */
} dnsp_txt_data;

/** SOA data; server writes are currently stubbed. Timers/TTL are in seconds.
 * Administrator is a DNS mailbox name, not a literal user@example.org address.
 */
typedef struct dnsp_soa_data {
    const char *primary_server; /**< Required absolute name of the primary name server. */
    const char *administrator;  /**< Required absolute DNS mailbox name, not a literal email address. */

    uint32_t serial;              /**< Zone's SOA serial number. */
    uint32_t refresh_seconds;     /**< Secondary-server refresh interval, in seconds. */
    uint32_t retry_seconds;       /**< Retry interval after a failed refresh, in seconds. */
    uint32_t expire_seconds;      /**< Expiration interval for secondary zone data, in seconds. */
    uint32_t minimum_ttl_seconds; /**< SOA minimum/negative-cache TTL, distinct from the RR TTL. */
} dnsp_soa_data;

/** RR payload selected by dnsp_record_view.type; pointers follow the view's lifetime. */
typedef union dnsp_record_data {
    dnsp_ip_data a;        /**< Payload for DNSP_TYPE_A. */
    dnsp_ip_data aaaa;     /**< Payload for DNSP_TYPE_AAAA. */
    dnsp_name_data cname;  /**< Payload for DNSP_TYPE_CNAME. */
    dnsp_name_data ptr;    /**< Payload for DNSP_TYPE_PTR. */
    dnsp_name_data ns;     /**< Payload for DNSP_TYPE_NS; read-only on the server. */
    dnsp_mx_data mx;       /**< Payload for DNSP_TYPE_MX. */
    dnsp_srv_data srv;     /**< Payload for DNSP_TYPE_SRV. */
    dnsp_txt_data txt;     /**< Payload for DNSP_TYPE_TXT. */
    dnsp_soa_data soa;     /**< Payload for DNSP_TYPE_SOA; read-only on the server. */
} dnsp_record_data;

/** Non-owning RR value view; type selects the union member.
 * Server metadata is inspected separately with dnsp_record_get_metadata().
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
    dnsp_record_type type; /**< RR type selecting the active data member; not DNSP_TYPE_ALL. */
    uint32_t ttl_seconds;  /**< RR time to live in seconds; zero is a value, not a default selector. */

    dnsp_record_data data; /**< Non-owning payload for the selected type. */
} dnsp_record_view;

/** Mask of the MS-DNSP record rank in dnsp_record_metadata.flags. */
#define DNSP_RECORD_RANK_MASK UINT32_C(0x000000ff)
/** Rank of an authoritative-zone record. */
#define DNSP_RECORD_RANK_ZONE UINT32_C(0x000000f0)
/** Rank of a glue address in an authoritative zone. */
#define DNSP_RECORD_RANK_GLUE UINT32_C(0x00000080)
/** Rank of an NS delegation record in an authoritative zone. */
#define DNSP_RECORD_RANK_NS_GLUE UINT32_C(0x00000082)
/** Rank of a preconfigured root hint. */
#define DNSP_RECORD_RANK_ROOT_HINT UINT32_C(0x00000008)
/** MS-DNSP flag indicating unknown/wire-format resource-record data. */
#define DNSP_RECORD_FLAG_WIRE_FORMAT UINT32_C(0x00100000)
/** MS-DNSP flag indicating an authoritative, locally hosted zone root. */
#define DNSP_RECORD_FLAG_AUTH_ZONE_ROOT UINT32_C(0x20000000)
/** MS-DNSP flag indicating a zone root (not necessarily locally hosted). */
#define DNSP_RECORD_FLAG_ZONE_ROOT UINT32_C(0x40000000)
/** MS-DNSP flag indicating cached data. */
#define DNSP_RECORD_FLAG_CACHE_DATA UINT32_C(0x80000000)

/** Read-only server metadata, separate from a record's writable value.
 * Obtain with dnsp_record_get_metadata(). Check available before interpreting
 * flags/timestamp: a local record has no observed server metadata. Unknown
 * flags are retained. The RPC header's dwSerial is intentionally not exposed;
 * MS-DNSP requires it to be ignored (unrelated to dnsp_soa_data.serial).
 */
typedef struct dnsp_record_metadata {
    uint8_t available; /**< 1 for a decoded server record; 0 for a local value. */

    uint32_t flags;     /**< Raw dwFlags: low-byte rank plus MS-DNSP flags; zero if unavailable. */
    uint32_t timestamp; /**< Raw dwTimeStamp: UTC hours since 1601-01-01; zero means static only if available. */
} dnsp_record_metadata;



/* Compound requests and their named write-step results. */

/** Create A/AAAA plus PTR. Both zones must exist on the selected DC.
 * reverse_zone_name == NULL requests most-specific existing zone selection.
 * Special classless delegations are not promised. PTR gets the address RR's
 * absolute owner as target and its TTL. No rollback on PTR failure.
 */
typedef struct dnsp_address_ptr_request {
    const char *zone_name;               /**< Required existing zone for the A/AAAA record. */
    const char *owner_name;              /**< Required address owner: "@", relative name or in-zone FQDN. */
    const dnsp_record *address_record;   /**< Borrowed A/AAAA record providing the address and TTL. */
    const char *reverse_zone_name;       /**< Existing reverse zone; NULL selects the most specific match. */
} dnsp_address_ptr_request;

/** Per-step report for dnsp_address_ptr_create(); contains no owned pointers.
 * Inspect each state and error, including on partial or uncertain completion.
 * No allocation or release is needed for the report itself.
 */
typedef struct dnsp_address_ptr_result {
    dnsp_step_result address; /**< Create the A/AAAA record. */
    dnsp_step_result ptr;     /**< Create the corresponding PTR record. */
} dnsp_address_ptr_result;



/** Rename ONE RR in one zone, not other RRs or a subtree. No PTR rewrite. */
typedef struct dnsp_record_rename_request {
    const char *zone_name;       /**< Required existing zone containing both owners. */
    const char *old_owner_name;  /**< Required current owner using the public owner-name rules. */
    const char *new_owner_name;  /**< Required different destination owner, after normalization. */
    const dnsp_record *record;  /**< Borrowed RR whose type/data and TTL are added at the new owner. */
} dnsp_record_rename_request;

/** Per-step report for dnsp_record_rename(); contains no owned pointers.
 * A confirmed add is not rolled back if the following deletion fails.
 * No allocation or release is needed for the report itself.
 */
typedef struct dnsp_record_rename_result {
    dnsp_step_result add_new;    /**< Add the RR under its new owner name. */
    dnsp_step_result delete_old; /**< Delete the RR under its old owner name. */
} dnsp_record_rename_result;



/** Per-step report for dnsp_zone_create(); contains no owned pointers.
 * Zone creation and update-policy configuration may be separate RPC writes.
 * A created zone is not automatically deleted if configuration fails.
 * No allocation or release is needed for the report itself.
 */
typedef struct dnsp_zone_create_result {
    dnsp_step_result create;            /**< Create the AD-integrated zone. */
    dnsp_step_result configure_updates; /**< Set its dynamic-update mode. */
} dnsp_zone_create_result;

#endif /* LIBDNSP_TYPES_H */
