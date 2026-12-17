/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_TYPES_H
#define LIBDNSP_TYPES_H

#include <stddef.h>
#include <stdint.h>

#include <libdnsp/error.h>

/**
 * @file
 * @brief Connection options, zone settings, record values and write results.
 * @see @ref dnsp_memory, @ref dnsp_names
 */



/** @brief Connection to one DC, opened by dnsp_client_open(). */
typedef struct dnsp_client dnsp_client;

/**
 * @brief Resource record without a zone or owner name.
 *
 * Records from dnsp_record_create() are mutable. Entries returned by
 * dnsp_record_list_get() are read-only and belong to the list.
 */
typedef struct dnsp_record dnsp_record;

/** @brief Settings for one zone, captured by dnsp_zone_query(). */
typedef struct dnsp_zone dnsp_zone;

/** @brief Zone summaries from dnsp_zones_list(). */
typedef struct dnsp_zone_list dnsp_zone_list;

/** @brief Immediate children of one node, returned by dnsp_nodes_list(). */
typedef struct dnsp_node_list dnsp_node_list;

/** @brief Records at one owner, returned by dnsp_records_list(). */
typedef struct dnsp_record_list dnsp_record_list;



/* Connection and authentication. */

/** @brief Required authentication method. */
typedef uint32_t dnsp_auth_type;

/** Values of dnsp_client_options::auth_type. */
enum {
    DNSP_AUTH_KERBEROS = 1, /**< Kerberos with an explicit credential cache. */
    DNSP_AUTH_NTLM = 2      /**< NTLM with an account name and password. */
};

/** @brief Kerberos credentials for dnsp_client_open(). */
typedef struct dnsp_kerberos_auth {
    /** Name of an existing application-owned cache, e.g. `FILE:/path/to/cache`.
     * Closing the client preserves the cache and its tickets.
     */
    const char *ccache_name;
} dnsp_kerberos_auth;

/** @brief NTLM credentials for dnsp_client_open(). */
typedef struct dnsp_ntlm_auth {
    const char *username; /**< Nonempty account name. */
    const char *domain;   /**< Account domain, or `NULL` for an empty domain. */

    /** May be empty but must not be `NULL`. Passwords must not appear in logs. */
    const char *password;
} dnsp_ntlm_auth;

/** @brief Server, credentials and timeouts for dnsp_client_open(). */
typedef struct dnsp_client_options {
    /** DC hostname or IP address, not a URL or RPC binding.
     * Kerberos service identification relies on the DC's DNS hostname.
     */
    const char *server;

    dnsp_auth_type auth_type; /**< Selects the active member of `auth`. */
    union {
        dnsp_kerberos_auth kerberos; /**< Parameters for DNSP_AUTH_KERBEROS. */
        dnsp_ntlm_auth ntlm;         /**< Parameters for DNSP_AUTH_NTLM. */
    } auth; /**< Credentials for the selected method. */

    /** Connection timeout in milliseconds; 0 selects 30 seconds.
     * Blocking DNS or GSS calls can delay timeout detection.
     */
    uint32_t connect_timeout_ms;

    /** Timeout per RPC in milliseconds; 0 selects 30 seconds. */
    uint32_t request_timeout_ms;
} dnsp_client_options;



/* Zones and DNS-tree navigation. */

/** @brief Zone type reported by the DC. */
typedef uint32_t dnsp_zone_type;

/** Values of dnsp_zone_info::type. */
enum {
    DNSP_ZONE_TYPE_UNKNOWN = 0,        /**< Unrecognized or unavailable zone type. */
    DNSP_ZONE_TYPE_PRIMARY = 1,        /**< Primary zone. */
    DNSP_ZONE_TYPE_SECONDARY = 2,      /**< Secondary zone. */
    DNSP_ZONE_TYPE_STUB = 3,           /**< Stub zone. */
    DNSP_ZONE_TYPE_FORWARDER = 4,      /**< Forwarder zone. */
    DNSP_ZONE_TYPE_CACHE = 5,          /**< Cache/root-hints zone. */
    DNSP_ZONE_TYPE_SECONDARY_CACHE = 6 /**< Secondary-cache zone. */
};

/** @brief AD directory partition holding a zone. */
typedef uint32_t dnsp_zone_scope;

/** Values of dnsp_zone_info::scope. */
enum {
    DNSP_ZONE_SCOPE_UNKNOWN = 0, /**< Scope unavailable. */
    DNSP_ZONE_SCOPE_DOMAIN = 1,  /**< Default domain DNS directory partition. */
    DNSP_ZONE_SCOPE_FOREST = 2,  /**< Default forest DNS directory partition. */
    DNSP_ZONE_SCOPE_CUSTOM = 3   /**< Custom partition; unavailable for zone creation. */
};

/** @brief Policy for accepting dynamic DNS updates. */
typedef uint32_t dnsp_zone_update_mode;

/** Values of dnsp_zone_info::update_mode. */
enum {
    DNSP_ZONE_UPDATES_UNKNOWN = 0,  /**< Policy unavailable. */
    DNSP_ZONE_UPDATES_SECURE = 1,   /**< Secure updates only. */
    DNSP_ZONE_UPDATES_DISABLED = 2, /**< Dynamic updates disabled. */
    DNSP_ZONE_UPDATES_UNSECURE = 3  /**< Secure and nonsecure updates. */
};

/**
 * @brief Basic zone settings from a list or a detailed query.
 *
 * dnsp_zones_list() derives the update policy from enumeration flags.
 * dnsp_zone_query() reads it directly from the ZoneInfo response.
 * The `is_` fields are booleans (0 or 1).
 */
typedef struct dnsp_zone_info {
    const char *name;                   /**< Lowercase zone name; only the root retains its final dot. */
    dnsp_zone_type type;                /**< Zone classification. */
    dnsp_zone_scope scope;              /**< Directory partition scope. */
    dnsp_zone_update_mode update_mode;  /**< Dynamic update policy. */

    /** Fully qualified directory partition name, or `NULL` if unavailable. */
    const char *directory_partition;

    /** Zone distinguished name, or `NULL` in list summaries and when unavailable. */
    const char *directory_dn;

    uint8_t is_reverse;       /**< Reverse lookup zone. */
    uint8_t is_ds_integrated; /**< Stored in Active Directory. */
    uint8_t is_read_only;     /**< Read-only on this DC. */
    uint8_t is_paused;        /**< Zone service is paused. */
    uint8_t is_shutdown;      /**< Zone service has stopped. */
} dnsp_zone_info;

/**
 * @brief IPv4 and IPv6 addresses in server order, without ports or scope IDs.
 *
 * Missing and empty lists both have `count == 0` and `addresses == NULL`.
 */
typedef struct dnsp_address_list {
    size_t count;                  /**< Number of addresses. */
    const char *const *addresses;   /**< Numeric address strings. */
} dnsp_address_list;

/** @brief Servers permitted to request a zone transfer. */
typedef uint32_t dnsp_zone_transfer_policy;

/** Values of dnsp_zone_transfer::policy. */
enum {
    DNSP_ZONE_TRANSFER_UNKNOWN = 0,   /**< Unrecognized server policy. */
    DNSP_ZONE_TRANSFER_ANY = 1,       /**< Transfer requests from any server are allowed. */
    DNSP_ZONE_TRANSFER_NS_ONLY = 2,   /**< Only servers listed in the zone's NS records. */
    DNSP_ZONE_TRANSFER_LIST_ONLY = 3, /**< Only servers in the secondaries address list. */
    DNSP_ZONE_TRANSFER_DISABLED = 4   /**< No zone transfers are allowed. */
};

/** @brief Recipients of zone change notifications. */
typedef uint32_t dnsp_zone_notify_policy;

/** Values of dnsp_zone_transfer::notify_policy. */
enum {
    DNSP_ZONE_NOTIFY_UNKNOWN = 0,         /**< Unrecognized server policy. */
    DNSP_ZONE_NOTIFY_DISABLED = 1,        /**< Notifications disabled. */
    DNSP_ZONE_NOTIFY_ALL_SECONDARIES = 2, /**< All secondary servers. */
    DNSP_ZONE_NOTIFY_LIST_ONLY = 3        /**< Only servers in `notify_servers`. */
};

/** Known MS-DNSP bits in dnsp_zone_properties::directory_partition_flags. */
enum {
    DNSP_DP_AUTOCREATED = 0x00000001,    /**< Automatically created partition. */
    DNSP_DP_LEGACY = 0x00000002,         /**< Legacy DNS storage. */
    DNSP_DP_DOMAIN_DEFAULT = 0x00000004, /**< Default domain DNS partition. */
    DNSP_DP_FOREST_DEFAULT = 0x00000008, /**< Default forest DNS partition. */
    DNSP_DP_ENLISTED = 0x00000010,       /**< Server enlisted in the partition. */
    DNSP_DP_DELETED = 0x00000020         /**< Partition marked for deletion. */
};

/** @brief Record aging and scavenging settings. */
typedef struct dnsp_zone_aging {
    uint8_t enabled;                        /**< 1 if aging is enabled. */
    uint32_t no_refresh_interval_hours;     /**< Interval before a record timestamp may be refreshed. */
    uint32_t refresh_interval_hours;        /**< Refresh window before a record becomes stale. */
    uint32_t available_for_scavenge_time_hours; /**< Raw `dwAvailForScavengeTime` in hours. */

    dnsp_address_list scavenge_servers;     /**< Servers allowed to scavenge; empty means unrestricted. */
} dnsp_zone_aging;

/** @brief Zone transfer and notification settings. */
typedef struct dnsp_zone_transfer {
    dnsp_zone_transfer_policy policy;       /**< Transfer permissions. */
    dnsp_zone_notify_policy notify_policy;  /**< Notification recipients. */

    dnsp_address_list masters;              /**< Upstream name servers. */
    dnsp_address_list secondaries;          /**< Allowed servers for DNSP_ZONE_TRANSFER_LIST_ONLY. */
    dnsp_address_list notify_servers;       /**< Recipients for DNSP_ZONE_NOTIFY_LIST_ONLY. */
    dnsp_address_list local_masters;        /**< Local override of the directory's master list. */
} dnsp_zone_transfer;

/** @brief Settings specific to forwarder zones. */
typedef struct dnsp_zone_forwarding {
    uint32_t timeout_seconds; /**< Forwarder response timeout in seconds. */
    uint8_t is_slave;         /**< 1 disables recursive fallback if forwarding fails. */
} dnsp_zone_forwarding;

/** @brief Zone storage and legacy name lookups. */
typedef struct dnsp_zone_storage {
    const char *data_file; /**< Zone file name, or `NULL` for a zone without a file. */

    uint8_t is_auto_created; /**< 1 if the DNS server created the zone automatically. */
    uint8_t uses_wins;       /**< 1 if WINS lookup is enabled. */
    uint8_t uses_nbstat;     /**< 1 if WINS-R (NetBIOS reverse lookup) is enabled. */
} dnsp_zone_storage;

/**
 * @brief Zone loading and transfer status.
 *
 * Transfer times are raw MS-DNSP DWORDs, distinct from `time_t` and record
 * aging timestamps. They may be zero on a primary zone.
 */
typedef struct dnsp_zone_status {
    uint32_t last_successful_soa_check; /**< Raw dwLastSuccessfulSoaCheck. */
    uint32_t last_successful_transfer;  /**< Raw dwLastSuccessfulXfr. */
    uint32_t last_transfer_attempt;     /**< Raw dwLastXfrAttempt. */
    uint32_t last_transfer_result;      /**< Raw server/Win32 status dwLastXfrResult; zero means success. */

    uint8_t is_queued_for_background_load; /**< 1 while waiting for a background load. */
    uint8_t is_background_loading;         /**< 1 while loading in the background. */
} dnsp_zone_status;

/**
 * @brief Read-only settings from dnsp_zone_get_properties().
 *
 * Fields that do not apply to the zone type retain the server's values.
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

/** @brief Options for dnsp_zone_create(). */
typedef struct dnsp_zone_create_options {
    const char *name;                  /**< The zone name determines whether lookups are forward or reverse. */
    dnsp_zone_scope scope;             /**< DOMAIN or FOREST; zero selects @ref DNSP_ZONE_SCOPE_DOMAIN. */
    dnsp_zone_update_mode update_mode; /**< Update policy; zero selects @ref DNSP_ZONE_UPDATES_SECURE. */
} dnsp_zone_create_options;



/** @brief One child from dnsp_nodes_list(). Counts cover authoritative data only. */
typedef struct dnsp_node_info {
    /** Name relative to the zone, such as `_ldap._tcp` under `_tcp`. */
    const char *name;

    uint32_t record_count; /**< Records at this node alone. */
    uint32_t child_count;  /**< Number of immediate children. */
} dnsp_node_info;



/* Resource record values. */

/** @brief DNS resource record type or query filter. */
typedef uint16_t dnsp_record_type;

/** Record types use their DNS type numbers. */
enum {
    DNSP_TYPE_ALL = 0,   /**< All types. Only valid as a read filter. */
    DNSP_TYPE_A = 1,     /**< IPv4 address. */
    DNSP_TYPE_NS = 2,    /**< Name server (read-only on the DC). */
    DNSP_TYPE_CNAME = 5, /**< Canonical-name alias. */
    DNSP_TYPE_SOA = 6,   /**< Start of authority (read-only on the DC). */
    DNSP_TYPE_PTR = 12,  /**< Domain-name pointer, commonly used for reverse DNS. */
    DNSP_TYPE_MX = 15,   /**< Mail exchanger and preference. */
    DNSP_TYPE_TXT = 16,  /**< One RR containing ordered character-string parts. */
    DNSP_TYPE_AAAA = 28, /**< IPv6 address. */
    DNSP_TYPE_SRV = 33   /**< Service location, priority, weight and port. */
};

/** @brief Address of an A or AAAA record. */
typedef struct dnsp_ip_data {
    /** Numeric IPv4 (A) or IPv6 (AAAA) address. Output uses normalized text. */
    const char *address;
} dnsp_ip_data;

/** @brief Target of a CNAME, PTR or NS record. */
typedef struct dnsp_name_data {
    /** Absolute @ref dnsp_names "DNS target". */
    const char *target;
} dnsp_name_data;

/** @brief Mail exchanger (MX). */
typedef struct dnsp_mx_data {
    uint16_t preference; /**< Lower values take precedence. */

    /** Absolute name of the mail server. */
    const char *exchange;
} dnsp_mx_data;

/** @brief SRV service endpoint. */
typedef struct dnsp_srv_data {
    uint16_t priority; /**< Lower values take precedence. */
    uint16_t weight;   /**< Relative weight among targets of equal priority. */
    uint16_t port;     /**< Service port. */

    /** Absolute name of the host providing the service. */
    const char *target;
} dnsp_srv_data;

/**
 * @brief One length-delimited part of a TXT record.
 *
 * Neither NUL termination nor UTF-8 encoding is required. Embedded NUL
 * bytes are invalid because Samba represents each part as a C string.
 */
typedef struct dnsp_txt_string {
    /** May be `NULL` only for an empty part. */
    const char *data;
    size_t length; /**< Part length in bytes (0 to 255). */
} dnsp_txt_string;

/** @brief Ordered parts of a single TXT record. */
typedef struct dnsp_txt_data {
    size_t count;                   /**< Number of parts (1 to 255). */
    const dnsp_txt_string *strings; /**< Part boundaries and order are preserved. */
} dnsp_txt_data;

/**
 * @brief SOA authority and timing parameters. All intervals are in seconds.
 *
 * The mailbox `hostmaster@example.org` has the DNS form `hostmaster.example.org.`.
 */
typedef struct dnsp_soa_data {
    const char *primary_server; /**< Absolute name of the primary name server. */
    const char *administrator;  /**< Administrator's mailbox in DNS notation. */

    uint32_t serial;              /**< Zone serial number. */
    uint32_t refresh_seconds;     /**< Interval between update checks by secondaries. */
    uint32_t retry_seconds;       /**< Delay after a failed refresh. */
    uint32_t expire_seconds;      /**< Maximum time a secondary may serve unrefreshed data. */
    uint32_t minimum_ttl_seconds; /**< Negative caching TTL, distinct from the SOA record's TTL. */
} dnsp_soa_data;

/** @brief Record data selected by dnsp_record_view::type. */
typedef union dnsp_record_data {
    dnsp_ip_data a;        /**< IPv4 address. */
    dnsp_ip_data aaaa;     /**< IPv6 address. */
    dnsp_name_data cname;  /**< Canonical name. */
    dnsp_name_data ptr;    /**< PTR target. */
    dnsp_name_data ns;     /**< Authoritative name server. */
    dnsp_mx_data mx;       /**< Mail exchanger and preference. */
    dnsp_srv_data srv;     /**< Service target, port and selection parameters. */
    dnsp_txt_data txt;     /**< Ordered text strings. */
    dnsp_soa_data soa;     /**< Zone authority and timers. */
} dnsp_record_data;

/**
 * @brief Record value shared by local edits and server reads.
 *
 * dnsp_record_create() and dnsp_record_set() copy the value. dnsp_record_get()
 * returns a @ref dnsp_memory "borrowed view". dnsp_record_get_metadata()
 * returns the server flags and aging timestamp separately.
 */
typedef struct dnsp_record_view {
    dnsp_record_type type; /**< Record type, excluding DNSP_TYPE_ALL. */
    uint32_t ttl_seconds;  /**< Time to live in seconds. Zero is a valid TTL. */

    dnsp_record_data data; /**< `type` selects the active member, e.g. `data.mx` for DNSP_TYPE_MX. */
} dnsp_record_view;

/** Mask for the low-byte rank in dnsp_record_metadata::flags. */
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

/**
 * @brief Server metadata observed when the record was read.
 *
 * `flags` and `timestamp` are meaningful only when `available` is 1.
 * Both are zero for local records. Writes omit metadata. The RPC header's
 * `dwSerial` is ignored, unlike dnsp_soa_data::serial.
 */
typedef struct dnsp_record_metadata {
    uint8_t available; /**< 1 for a server record, 0 for a local value. */

    uint32_t flags;     /**< Raw `dwFlags` including unknown bits; rank is `flags & DNSP_RECORD_RANK_MASK`. */
    uint32_t timestamp; /**< UTC hours since 1601-01-01; zero on a server record means static. */
} dnsp_record_metadata;



/* Compound requests and their named write-step results. */

/** @brief Address and reverse lookup pair for dnsp_address_ptr_create(). */
typedef struct dnsp_address_ptr_request {
    const char *zone_name;               /**< Zone for the address record. */
    const char *owner_name;              /**< @ref dnsp_names "Owner" of the address and target of the PTR. */
    const dnsp_record *address_record;   /**< A or AAAA record supplying the address and TTL. */
    /** Reverse zone containing the reversed address. `NULL` selects the most
     * specific existing match on this DC. An empty string is invalid.
     */
    const char *reverse_zone_name;
} dnsp_address_ptr_request;

/** @brief Write results for dnsp_address_ptr_create(). */
typedef struct dnsp_address_ptr_result {
    dnsp_step_result address; /**< Address record creation. */
    dnsp_step_result ptr;     /**< Reverse record creation. */
} dnsp_address_ptr_result;



/** @brief Source and destination for dnsp_record_rename(). */
typedef struct dnsp_record_rename_request {
    const char *zone_name;       /**< Zone containing both owners. */
    const char *old_owner_name;  /**< Current @ref dnsp_names "owner". */
    const char *new_owner_name;  /**< Must differ from the old owner after normalization. */
    const dnsp_record *record;  /**< Record to move, including the desired TTL. */
} dnsp_record_rename_request;

/** @brief Write results for dnsp_record_rename(). */
typedef struct dnsp_record_rename_result {
    dnsp_step_result add_new;    /**< Addition at the new owner. */
    dnsp_step_result delete_old; /**< Removal from the old owner. */
} dnsp_record_rename_result;



/** @brief Write results for dnsp_zone_create(). */
typedef struct dnsp_zone_create_result {
    dnsp_step_result create;            /**< Zone creation. */
    dnsp_step_result configure_updates; /**< Dynamic update policy change. */
} dnsp_zone_create_result;

#endif /* LIBDNSP_TYPES_H */
