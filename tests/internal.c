/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <charset.h>
#include <locale.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

enum mock_reply_kind {
    REPLY_NORMAL,
    REPLY_NULL_RECORDS,
    REPLY_MISSING_NODES,
    REPLY_MISSING_RECORDS,
    REPLY_INVALID_TXT,
    REPLY_UNSUPPORTED_RECORD,
    REPLY_MULTIPLE_NODES,
    REPLY_MISSING_ZONE_NAME,
    REPLY_MISSING_ZONES,
    REPLY_EMPTY,
};

enum mock_address_kind {
    ADDRESS_MIXED,
    ADDRESS_COUNT_MISMATCH,
    ADDRESS_MISSING_ARRAY,
    ADDRESS_UNKNOWN_FAMILY,
    ADDRESS_FAMILY_MISMATCH,
    ADDRESS_BAD_FAMILY_ENCODING,
    ADDRESS_EMPTY,
    ADDRESS_IPV4_ONLY,
    ADDRESS_IPV6_ONLY,
};

enum zone_address_slot {
    ZONE_MASTERS,
    ZONE_SECONDARIES,
    ZONE_NOTIFY,
    ZONE_SCAVENGE,
    ZONE_LOCAL_MASTERS,
    ZONE_ADDRESS_LIST_COUNT,
};

/* DNS_ADDR uses Windows sockaddr families, not the host's AF_INET6. */
enum { WINDOWS_AF_INET = 2, WINDOWS_AF_INET6 = 23 };

/* Only the transport boundary is replaced. Production name, conversion,
 * result, zone, node, record and compound-operation code runs unchanged.
 * Each CTest invocation starts with a fresh process and this zeroed state.
 */
static struct {
    unsigned updates;
    unsigned operations;
    unsigned fail_update;
    unsigned unknown_update;
    unsigned fail_operation;
    enum mock_reply_kind reply;
    bool override_own_reply;
    enum mock_reply_kind own_reply;
    unsigned enum_calls;
    unsigned fail_enum;
    bool children;
    bool node_counts;
    uint16_t record_count;
    uint32_t child_count;
    bool zone_properties;
    bool override_zone_type;
    uint32_t zone_type;
    bool non_ds_zone;
    bool override_zone_policies;
    enum DNS_ZONE_SECONDARY_SECURITY transfer_policy;
    enum DNS_ZONE_NOTIFY_LEVEL notify_policy;
    unsigned query_calls;
    enum zone_address_slot address_list;
    enum mock_address_kind address_kind;
    bool check_metadata_writes;
    const char *expected_enum_owner;
    const char *expected_add_owner;
    const char *expected_delete_owner;
    const char *expected_ptr_target;
} mock;

/* Fail one allocation boundary at a time in the directly compiled code.
 * Shared-library internals and unrelated processes are not interposed.
 */
static long fail_after = -1;

static bool allocation_fails(void)
{
    if (fail_after < 0) {
        return false;
    }
    return fail_after-- == 0;
}

void *__real_talloc_named_const(const void *, size_t, const char *);
void *__wrap_talloc_named_const(const void *ctx, size_t size, const char *name)
{
    return allocation_fails() ? NULL : __real_talloc_named_const(ctx, size, name);
}

void *__real__talloc_zero(const void *, size_t, const char *);
void *__wrap__talloc_zero(const void *ctx, size_t size, const char *name)
{
    return allocation_fails() ? NULL : __real__talloc_zero(ctx, size, name);
}

void *__real__talloc_zero_array(const void *, size_t, unsigned, const char *);
void *__wrap__talloc_zero_array(const void *ctx, size_t size, unsigned count, const char *name)
{
    return allocation_fails() ? NULL : __real__talloc_zero_array(ctx, size, count, name);
}

char *__real_talloc_strdup(const void *, const char *);
char *__wrap_talloc_strdup(const void *ctx, const char *text)
{
    return allocation_fails() ? NULL : __real_talloc_strdup(ctx, text);
}

char *__real_talloc_strndup(const void *, const char *, size_t);
char *__wrap_talloc_strndup(const void *ctx, const char *text, size_t length)
{
    return allocation_fails() ? NULL : __real_talloc_strndup(ctx, text, length);
}

char *__wrap_talloc_asprintf(const void *ctx, const char *format, ...)
{
    if (allocation_fails()) {
        return NULL;
    }
    va_list ap;
    va_start(ap, format);
    char *result = talloc_vasprintf(ctx, format, ap);
    va_end(ap);
    return result;
}

static dnsp_client *client_new(void)
{
    dnsp_client *client = talloc_zero(NULL, dnsp_client);
    CHECK(client != NULL);
    client->mem_ctx = client;
    return client;
}

static dnsp_record *address_record(void)
{
    dnsp_error error;
    dnsp_record_view view = {0};
    view.type = DNSP_TYPE_A;
    view.ttl_seconds = 300;
    view.data.a.address = "192.0.2.10";

    dnsp_record *record = dnsp_record_create(&view, &error);
    CHECK(record != NULL && error.code == DNSP_OK);
    return record;
}



bool dnsp_rpc_enum(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                   const char *owner, dnsp_record_type type, uint32_t flags,
                   struct DNS_RPC_RECORDS_ARRAY **out, dnsp_error *error)
{
    (void)client;
    (void)zone;
    (void)owner;
    (void)type;
    const enum mock_reply_kind reply = mock.override_own_reply && (flags & DNS_RPC_VIEW_NO_CHILDREN) ?
        mock.own_reply : mock.reply;
    CHECK(dnsp_error_begin(error));
    *out = NULL;
    if (mock.expected_enum_owner) {
        CHECK(strcmp(owner, mock.expected_enum_owner) == 0);
    }
    if (++mock.enum_calls == mock.fail_enum) {
        dnsp_error_set(error, DNSP_ERROR_ACCESS_DENIED, 0, 0, "Injected enumeration denial");
        return false;
    }
    if (reply == REPLY_NULL_RECORDS) {
        return true;
    }

    struct DNS_RPC_RECORDS_ARRAY *raw = talloc_zero(ctx, struct DNS_RPC_RECORDS_ARRAY);
    CHECK(raw != NULL);
    *out = raw;
    if (reply == REPLY_EMPTY) {
        return true;
    }
    raw->count = reply == REPLY_MULTIPLE_NODES ? 2 : 1;
    if (reply == REPLY_MISSING_NODES) {
        return true;
    }
    raw->rec = talloc_zero_array(raw, struct DNS_RPC_RECORDS, raw->count);
    CHECK(raw->rec != NULL);
    raw->rec[0].dnsNodeName.str = talloc_strdup(raw, "child");
    CHECK(raw->rec[0].dnsNodeName.str != NULL);
    raw->rec[0].wRecordCount = 1;
    raw->rec[0].dwChildCount = mock.children && (flags & DNS_RPC_VIEW_ONLY_CHILDREN) ? 1 : 0;
    if (mock.node_counts) {
        raw->rec[0].wRecordCount = mock.children && (flags & DNS_RPC_VIEW_ONLY_CHILDREN) ? 0 : mock.record_count;
        raw->rec[0].dwChildCount = flags & DNS_RPC_VIEW_ONLY_CHILDREN ? mock.child_count : 0;
    }
    if (reply == REPLY_MISSING_RECORDS) {
        return true;
    }
    if (raw->rec[0].wRecordCount != 0) {
        raw->rec[0].records = talloc_zero_array(raw, struct DNS_RPC_RECORD, raw->rec[0].wRecordCount);
        CHECK(raw->rec[0].records != NULL);
    }
    for (size_t i = 0; i < raw->rec[0].wRecordCount; ++i) {
        struct DNS_RPC_RECORD *record = &raw->rec[0].records[i];

        record->dwTtlSeconds = 300;
        record->dwFlags = DNS_RANK_ZONE;
        record->dwTimeStamp = 1234567;
        if (reply == REPLY_INVALID_TXT) {
            record->wType = DNS_TYPE_TXT;
            record->data.txt.count = 1;
        } else if (reply == REPLY_UNSUPPORTED_RECORD) {
            record->wType = DNS_TYPE_DNAME;
            record->data.name.str = talloc_strdup(raw, "target.example.org.");
            CHECK(record->data.name.str != NULL);
            record->data.name.len = strlen(record->data.name.str);
        } else {
            record->wType = DNS_TYPE_A;
            record->data.ipv4 = talloc_strdup(raw, "192.0.2.10");
            CHECK(record->data.ipv4 != NULL);
        }
    }
    return true;
}

static struct DNS_ADDR_ARRAY *mock_address_list(TALLOC_CTX *ctx, unsigned suffix)
{
    struct DNS_ADDR_ARRAY *list = talloc_zero(ctx, struct DNS_ADDR_ARRAY);
    CHECK(list != NULL);
    list->MaxCount = list->AddrCount = 2;
    list->AddrArray = talloc_zero_array(list, struct DNS_ADDR, 2);
    CHECK(list->AddrArray != NULL);

    unsigned char *v4 = (unsigned char *)list->AddrArray[0].MaxSa;
    /* Family is at byte 0; IPv4 address starts at 4, IPv6 at 8. */
    v4[0] = WINDOWS_AF_INET;
    v4[4] = 192;
    v4[6] = 2;
    v4[7] = suffix;
    unsigned char *v6 = (unsigned char *)list->AddrArray[1].MaxSa;
    v6[0] = WINDOWS_AF_INET6;
    v6[8] = 0x20;
    v6[9] = 0x01;
    v6[10] = 0x0d;
    v6[11] = 0xb8;
    v6[23] = suffix;
    return list;
}

static void mock_zone_properties(struct DNS_RPC_ZONE_INFO_LONGHORN *raw)
{
    raw->pszDataFile = talloc_strdup(raw, "example.org.dns");
    raw->pwszZoneDn = talloc_strdup(raw, "DC=example.org,CN=MicrosoftDNS");
    CHECK(raw->pszDataFile && raw->pwszZoneDn);
    raw->dwRpcStructureVersion = 2;
    raw->dwDpFlags = DNS_DP_AUTOCREATED | DNS_DP_DOMAIN_DEFAULT | DNS_DP_ENLISTED | 0x80000000u;
    raw->fAllowUpdate = DNS_ZONE_UPDATE_SECURE;
    /* Deliberately noncanonical true values exercise normalization to 0/1. */
    raw->fAutoCreated = 9;
    raw->fUseWins = 3;
    raw->fUseNbstat = 4;
    raw->fAging = 5;
    raw->dwNoRefreshInterval = 168;
    raw->dwRefreshInterval = 72;
    raw->dwAvailForScavengeTime = 31;
    raw->fSecureSecondaries = DNS_ZONE_SECSECURE_NO_XFER;
    raw->fNotifyLevel = DNS_ZONE_NOTIFY_LIST_ONLY;
    raw->dwForwarderTimeout = 12;
    raw->fForwarderSlave = 6;
    raw->dwLastSuccessfulSoaCheck = 123;
    raw->dwLastSuccessfulXfr = 456;
    raw->dwLastXfrAttempt = 789;
    raw->dwLastXfrResult = 9002;
    raw->fQueuedForBackgroundLoad = 7;
    raw->fBackgroundLoadInProgress = 8;
    if (mock.override_zone_policies) {
        raw->fSecureSecondaries = mock.transfer_policy;
        raw->fNotifyLevel = mock.notify_policy;
    }

    struct DNS_ADDR_ARRAY **lists[] = {
        [ZONE_MASTERS] = &raw->aipMasters,
        [ZONE_SECONDARIES] = &raw->aipSecondaries,
        [ZONE_NOTIFY] = &raw->aipNotify,
        [ZONE_SCAVENGE] = &raw->aipScavengeServers,
        [ZONE_LOCAL_MASTERS] = &raw->aipLocalMasters,
    };
    for (size_t i = 0; i < ARRAY_SIZE(lists); ++i) {
        /* A distinct sample-address suffix identifies each list in assertions. */
        *lists[i] = mock_address_list(raw, i + 1);
        if (i == mock.address_list) {
            struct DNS_ADDR_ARRAY *list = *lists[i];
            switch (mock.address_kind) {
            case ADDRESS_COUNT_MISMATCH:
                list->MaxCount = 1;
                break;
            case ADDRESS_MISSING_ARRAY:
                TALLOC_FREE(list->AddrArray);
                break;
            case ADDRESS_UNKNOWN_FAMILY:
                list->AddrArray[0].MaxSa[0] = 10; /* Linux AF_INET6, invalid in a Windows sockaddr. */
                break;
            case ADDRESS_FAMILY_MISMATCH:
                list->Family = WINDOWS_AF_INET;
                break;
            case ADDRESS_BAD_FAMILY_ENCODING:
                list->AddrArray[0].MaxSa[1] = 1;
                break;
            case ADDRESS_EMPTY:
                list->AddrCount = 0; /* Other fields must be ignored. */
                break;
            case ADDRESS_IPV4_ONLY:
                list->MaxCount = list->AddrCount = 1;
                list->Family = WINDOWS_AF_INET;
                break;
            case ADDRESS_IPV6_ONLY:
                list->MaxCount = list->AddrCount = 1;
                list->Family = WINDOWS_AF_INET6;
                list->AddrArray[0] = list->AddrArray[1];
                break;
            case ADDRESS_MIXED:
                break;
            }
        }
    }
}

bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error)
{
    (void)client;
    CHECK(strcmp(operation, "ZoneInfo") == 0);
    CHECK(dnsp_error_begin(error));
    ++mock.query_calls;
    /* Fault injection targets production allocation/copying, not fixture setup. */
    long saved_fail_after = fail_after;
    fail_after = -1;
    *type = DNSSRV_TYPEID_ZONE_INFO;
    data->ZoneInfo = talloc_zero(ctx, struct DNS_RPC_ZONE_INFO_LONGHORN);
    CHECK(data->ZoneInfo != NULL);
    if (mock.reply == REPLY_MISSING_ZONE_NAME) {
        fail_after = saved_fail_after;
        return true;
    }
    data->ZoneInfo->pszZoneName = talloc_strdup(data->ZoneInfo, zone);
    data->ZoneInfo->pszDpFqdn = talloc_strdup(data->ZoneInfo, "DomainDnsZones.example.org");
    CHECK(data->ZoneInfo->pszZoneName && data->ZoneInfo->pszDpFqdn);
    data->ZoneInfo->dwZoneType = mock.override_zone_type ? mock.zone_type : DNS_ZONE_TYPE_PRIMARY;
    data->ZoneInfo->fUseDatabase = !mock.non_ds_zone;
    data->ZoneInfo->fReverse = strstr(zone, "arpa") != NULL;
    if (mock.zone_properties) {
        mock_zone_properties(data->ZoneInfo);
    }
    fail_after = saved_fail_after;
    return true;
}

bool dnsp_rpc_complex(dnsp_client *client, TALLOC_CTX *ctx,
                      enum DNS_RPC_TYPEID input_type, union DNSSRV_RPC_UNION input,
                      enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data,
                      dnsp_error *error)
{
    (void)client;
    CHECK(input_type == DNSSRV_TYPEID_DWORD);
    CHECK(input.Dword == (DNS_ZONE_REQUEST_FORWARD | DNS_ZONE_REQUEST_REVERSE));
    CHECK(dnsp_error_begin(error));
    *type = DNSSRV_TYPEID_ZONE_LIST;
    data->ZoneList = talloc_zero(ctx, struct DNS_RPC_ZONE_LIST_DOTNET);
    CHECK(data->ZoneList != NULL);
    if (mock.reply == REPLY_EMPTY) {
        return true;
    }
    const char *names[] = {"0.192.in-addr.arpa", "2.0.192.in-addr.arpa"};
    data->ZoneList->dwZoneCount = ARRAY_SIZE(names);
    if (mock.reply == REPLY_MISSING_ZONES) {
        return true;
    }
    data->ZoneList->ZoneArray = talloc_zero_array(data->ZoneList, struct DNS_RPC_ZONE_DOTNET *, ARRAY_SIZE(names));
    CHECK(data->ZoneList->ZoneArray != NULL);
    for (size_t i = 0; i < ARRAY_SIZE(names); ++i) {
        struct DNS_RPC_ZONE_DOTNET *zone = talloc_zero(data->ZoneList, struct DNS_RPC_ZONE_DOTNET);
        CHECK(zone != NULL);
        data->ZoneList->ZoneArray[i] = zone;
        zone->pszZoneName = talloc_strdup(zone, names[i]);
        CHECK(zone->pszZoneName != NULL);
        zone->ZoneType = DNS_ZONE_TYPE_PRIMARY;
    }
    return true;
}

bool dnsp_rpc_operation(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                        const char *operation, enum DNS_RPC_TYPEID type,
                        union DNSSRV_RPC_UNION data, dnsp_error *error)
{
    (void)client;
    (void)ctx;
    (void)zone;
    (void)type;
    (void)data;
    CHECK(operation != NULL);
    CHECK(dnsp_error_begin(error));
    ++mock.operations;
    if (mock.operations == mock.fail_operation) {
        dnsp_error_set(error, DNSP_ERROR_ACCESS_DENIED, DNSP_ERROR_SOURCE_WERROR,
                       W_ERROR_V(WERR_ACCESS_DENIED), "injected operation denial");
        return false;
    }
    return true;
}

bool dnsp_rpc_update(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                     const char *owner, struct DNS_RPC_RECORD_BUF *add,
                     struct DNS_RPC_RECORD_BUF *remove, dnsp_error *error)
{
    (void)client;
    (void)ctx;
    CHECK(zone && owner && (add || remove));
    CHECK(dnsp_error_begin(error));
    ++mock.updates;
    if (add && add->rec.wType != DNS_TYPE_PTR && mock.expected_add_owner) {
        CHECK(strcmp(owner, mock.expected_add_owner) == 0);
    }
    if (remove && mock.expected_delete_owner) {
        CHECK(strcmp(owner, mock.expected_delete_owner) == 0);
    }
    if (mock.check_metadata_writes) {
        const struct DNS_RPC_RECORD_BUF *buffers[] = {add, remove};
        for (size_t i = 0; i < ARRAY_SIZE(buffers); ++i) {
            if (buffers[i]) {
                CHECK(buffers[i]->rec.dwFlags == 0 && buffers[i]->rec.dwSerial == 0);
                CHECK(buffers[i]->rec.dwTimeStamp == 0 && buffers[i]->rec.dwReserved == 0);
            }
        }
    }
    if (add && add->rec.wType == DNS_TYPE_PTR) {
        CHECK(strcmp(zone, "2.0.192.in-addr.arpa") == 0);
        CHECK(strcmp(owner, "10") == 0);
        CHECK(strcmp(add->rec.data.ptr.str, mock.expected_ptr_target ?
                     mock.expected_ptr_target : "host.example.org.") == 0);
    }
    if (mock.updates == mock.fail_update || mock.updates == mock.unknown_update) {
        dnsp_error_set(error,
                       mock.updates == mock.unknown_update ? DNSP_ERROR_OUTCOME_UNKNOWN : DNSP_ERROR_ACCESS_DENIED,
                       DNSP_ERROR_SOURCE_NTSTATUS,
                       mock.updates == mock.unknown_update ? NT_STATUS_V(NT_STATUS_IO_TIMEOUT) :
                           NT_STATUS_V(NT_STATUS_ACCESS_DENIED),
                       "injected update failure");
        return false;
    }
    return true;
}



static void names_normalization(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    dnsp_error error;
    CHECK(ctx && dnsp_error_begin(&error));
    char *name = dnsp_name_normalize(ctx, "_LDAP._TCP.Example.ORG.", &error);
    CHECK(name && strcmp(name, "_ldap._tcp.example.org") == 0);
    name = dnsp_name_target(ctx, ".", &error);
    CHECK(name && strcmp(name, ".") == 0);
    name = dnsp_name_target(ctx, "Host.Example.Org", &error);
    CHECK(name && strcmp(name, "host.example.org.") == 0);

    const char *invalid[] = {NULL, "", ".example", "a..b", "a..", "a b", "a/b", "a@b", "\xc3\xa9.example"};
    for (size_t i = 0; i < ARRAY_SIZE(invalid); ++i) {
        CHECK(dnsp_name_normalize(ctx, invalid[i], &error) == NULL);
        CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    }
    char label[65];
    memset(label, 'a', 64);
    label[63] = '\0';
    CHECK(dnsp_name_normalize(ctx, label, &error) != NULL);
    label[63] = 'a';
    label[64] = '\0';
    CHECK(dnsp_name_normalize(ctx, label, &error) == NULL);
    char longest[255];
    memset(longest, 'a', sizeof(longest));
    longest[63] = longest[127] = longest[191] = '.';
    longest[253] = '\0';
    CHECK(dnsp_name_normalize(ctx, longest, &error) != NULL);
    longest[253] = 'a';
    longest[254] = '\0';
    CHECK(dnsp_name_normalize(ctx, longest, &error) == NULL);
    talloc_free(ctx);
}

static void names_owners(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    dnsp_error error;
    CHECK(ctx && dnsp_error_begin(&error));
    CHECK(!dnsp_name_in_zone("notexample.org", "example.org"));
    const struct { const char *zone, *input, *expected; } cases[] = {
        {"example.org", "@", "@"},
        {"example.org", "Example.Org.", "@"},
        {"example.org", "WWW.Example.Org.", "www"},
        {"example.org", "branch.leaf", "branch.leaf"},
        {"example.org", "notexample.org", "notexample.org"},
        {"example.org", "host.example.org.example.org.", "host.example.org"},
        {".", "WWW.Example.Org.", "www.example.org"},
        {".", ".", "@"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        char *owner = dnsp_name_owner(ctx, cases[i].zone, cases[i].input, &error);
        CHECK(owner && strcmp(owner, cases[i].expected) == 0);
    }
    CHECK(dnsp_name_owner(ctx, "example.org", "other.org.", &error) == NULL);
    CHECK(dnsp_name_owner(ctx, "example.org", NULL, &error) == NULL);
    CHECK(dnsp_name_owner(ctx, "example.org", "", &error) == NULL);
    CHECK(dnsp_name_in_zone("WWW.Example.Org.", "example.org."));
    CHECK(dnsp_name_in_zone("example.org", "."));
    char *absolute = dnsp_name_absolute(ctx, "example.org", "www", &error);
    CHECK(absolute && strcmp(absolute, "www.example.org.") == 0);
    absolute = dnsp_name_absolute(ctx, ".", "www", &error);
    CHECK(absolute && strcmp(absolute, "www.") == 0);
    talloc_free(ctx);
}

static void names_locales(void)
{
    const char *locales[] = {"C", "C.UTF-8", "tr_TR.UTF-8", "tr_TR"};

    for (size_t i = 0; i < ARRAY_SIZE(locales); ++i) {
        locale_t locale = newlocale(LC_CTYPE_MASK, locales[i], (locale_t)0);
        if (!locale) {
            CHECK(i != 0);
            printf("Optional locale unavailable: %s\n", locales[i]);
            continue;
        }
        locale_t previous = uselocale(locale);
        CHECK(previous != (locale_t)0);
        TALLOC_CTX *ctx = talloc_new(NULL);
        dnsp_error error;
        CHECK(ctx && dnsp_error_begin(&error));

        char *name = dnsp_name_normalize(ctx, "ABCDEFGHIJKLMNOPQRSTUVWXYZ.INVALID.", &error);
        CHECK(name && strcmp(name, "abcdefghijklmnopqrstuvwxyz.invalid") == 0);
        CHECK(dnsp_name_in_zone("HOST.EXAMPLE.INVALID.", "example.invalid"));
        CHECK(!dnsp_name_in_zone("HOST.NOTEXAMPLE.INVALID.", "example.invalid"));
        CHECK(dnsp_name_equal("MAIL.EXAMPLE.INVALID.", "mail.example.invalid"));
        CHECK(!dnsp_name_equal("MAIL.EXAMPLE.INVALID.", "main.example.invalid"));
        CHECK(dnsp_name_equal("i", "I."));
        CHECK(!dnsp_name_equal("I", "\xc4\xb1"));
        name = dnsp_name_owner(ctx, "example.invalid", "HOST.EXAMPLE.INVALID.", &error);
        CHECK(name && strcmp(name, "host") == 0);

        talloc_free(ctx);
        CHECK(uselocale(previous) != (locale_t)0);
        freelocale(locale);
    }
}

static void names_reverse(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    dnsp_error error;
    dnsp_record *record = address_record();
    char *name = dnsp_reverse_name(ctx, record, &error);
    CHECK(name && strcmp(name, "10.2.0.192.in-addr.arpa") == 0);

    dnsp_record_view view = {0};
    view.type = DNSP_TYPE_AAAA;
    view.data.aaaa.address = "2001:db8::1";
    dnsp_record_set(record, &view, &error);
    CHECK(error.code == DNSP_OK);
    name = dnsp_reverse_name(ctx, record, &error);
    CHECK(name && strcmp(name,
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa") == 0);
    dnsp_record_free(record);
    talloc_free(ctx);
}

static void conversions_encode(void)
{
    TALLOC_CTX *ctx = talloc_new(NULL);
    dnsp_error error;
    struct DNS_RPC_RECORD_BUF rpc;
    dnsp_record_view view = {0};
    view.type = DNSP_TYPE_MX;
    view.ttl_seconds = 321;
    view.data.mx.preference = 17;
    view.data.mx.exchange = "mail.example.org.";
    CHECK(dnsp_record_to_rpc(ctx, &view, &rpc, &error));
    CHECK(rpc.rec.wType == DNS_TYPE_MX && rpc.rec.dwTtlSeconds == 321);
    CHECK(rpc.rec.data.mx.wPreference == 17);
    CHECK(rpc.rec.data.mx.nameExchange.len == 17);
    CHECK(rpc.rec.data.mx.nameExchange.str == view.data.mx.exchange);

    dnsp_txt_string parts[] = {{"one", 3}, {"", 0}};
    view.type = DNSP_TYPE_TXT;
    view.data.txt.count = 2;
    view.data.txt.strings = parts;
    CHECK(dnsp_record_to_rpc(ctx, &view, &rpc, &error));
    CHECK(rpc.rec.data.txt.count == 2);
    CHECK(rpc.rec.data.txt.str[0].len == 3 && rpc.rec.data.txt.str[1].len == 0);
    CHECK(rpc.rec.data.txt.str[0].str == parts[0].data);
    talloc_free(ctx);
}

static void conversions_decode(void)
{
    dnsp_record *record = address_record();
    dnsp_error error;
    TALLOC_CTX *ctx = talloc_new(NULL);
    struct DNS_RPC_RECORD raw = {0};
    raw.wType = DNS_TYPE_MX;
    raw.dwTtlSeconds = 654;
    raw.data.mx.wPreference = 23;
    raw.data.mx.nameExchange.str = talloc_strdup(ctx, "MAIL.Example.Org");
    CHECK(raw.data.mx.nameExchange.str != NULL);
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    talloc_free(ctx);

    dnsp_record_view view;
    dnsp_record_get(record, &view, &error);
    CHECK(error.code == DNSP_OK);
    CHECK(view.type == DNSP_TYPE_MX && view.ttl_seconds == 654);
    CHECK(view.data.mx.preference == 23);
    CHECK(strcmp(view.data.mx.exchange, "mail.example.org.") == 0);
    dnsp_record_free(record);
}

static void malformed_rpc(void)
{
    dnsp_record *record = address_record();
    dnsp_error error;
    struct DNS_RPC_RECORD raw = {0};
    raw.wType = DNS_TYPE_TXT;
    raw.data.txt.count = 1;
    CHECK(!dnsp_record_from_rpc(record, &raw, &error));
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
    struct DNS_RPC_NAME part = {0};
    raw.data.txt.str = &part;
    CHECK(!dnsp_record_from_rpc(record, &raw, &error));
    part.str = "abc";
    part.len = 2;
    CHECK(!dnsp_record_from_rpc(record, &raw, &error));
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
    raw.wType = DNS_TYPE_MX;
    memset(&raw.data, 0, sizeof(raw.data));
    CHECK(!dnsp_record_from_rpc(record, &raw, &error));
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);

    dnsp_record_view view;
    dnsp_record_get(record, &view, &error);
    CHECK(view.type == DNSP_TYPE_A && strcmp(view.data.a.address, "192.0.2.10") == 0);
    dnsp_record_free(record);
}

static void allocation_stability(void)
{
    dnsp_record *record = address_record();
    dnsp_error error;
    dnsp_record_view view = {0};
    const size_t blocks = talloc_total_blocks(record);
    const size_t bytes = talloc_total_size(record);

    for (int i = 0; i < 500; ++i) {
        view.type = DNSP_TYPE_A;
        view.data.a.address = "192.0.2.20";
        dnsp_record_set(record, &view, &error);
        CHECK(error.code == DNSP_OK);
        CHECK(talloc_total_blocks(record) == blocks);
        CHECK(talloc_total_size(record) == bytes);

        view.type = DNSP_TYPE_SOA;
        view.data.soa.primary_server = "ns.example.org.";
        view.data.soa.administrator = "invalid name";
        dnsp_record_set(record, &view, &error);
        CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
        CHECK(talloc_total_blocks(record) == blocks);
        CHECK(talloc_total_size(record) == bytes);
    }
    dnsp_record_free(record);
}

static void allocation_failures(void)
{
    unsigned failed = 0;
    bool succeeded = false;

    for (long allocation = 0; allocation < 16; ++allocation) {
        dnsp_record *record = address_record();
        dnsp_record_view old;
        dnsp_error error;
        dnsp_record_get(record, &old, &error);
        size_t blocks = talloc_total_blocks(record);
        dnsp_record_view replacement = {0};
        replacement.type = DNSP_TYPE_SOA;
        replacement.data.soa.primary_server = "ns.example.org.";
        replacement.data.soa.administrator = "hostmaster.example.org.";

        fail_after = allocation;
        dnsp_record_set(record, &replacement, &error);
        fail_after = -1;
        if (error.code == DNSP_OK) {
            succeeded = true;
            dnsp_record_free(record);
            break;
        }
        CHECK(error.code == DNSP_ERROR_NO_MEMORY);
        CHECK(talloc_total_blocks(record) == blocks);
        CHECK(record->value.type == DNSP_TYPE_A);
        CHECK(record->value.data.a.address == old.data.a.address);
        CHECK(strcmp(old.data.a.address, "192.0.2.10") == 0);
        ++failed;
        dnsp_record_free(record);
    }
    CHECK(succeeded && failed >= 3);

    failed = 0;
    succeeded = false;
    dnsp_txt_string parts[] = {{"one", 3}, {"two", 3}};
    dnsp_record_view input = {0};
    input.type = DNSP_TYPE_TXT;
    input.data.txt.count = 2;
    input.data.txt.strings = parts;
    for (long allocation = 0; allocation < 16; ++allocation) {
        dnsp_error error;
        size_t blocks = talloc_total_blocks(NULL);
        fail_after = allocation;
        dnsp_record *record = dnsp_record_create(&input, &error);
        fail_after = -1;
        if (record) {
            CHECK(error.code == DNSP_OK);
            succeeded = true;
            dnsp_record_free(record);
            break;
        }
        CHECK(error.code == DNSP_ERROR_NO_MEMORY);
        CHECK(talloc_total_blocks(NULL) == blocks);
        ++failed;
    }
    CHECK(succeeded && failed >= 3);
}

static void result_lifetime(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.children = true;
    dnsp_record_list *records = dnsp_records_list(client, "example.org", "host", DNSP_TYPE_A, &error);
    CHECK(records && error.code == DNSP_OK);
    dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
    CHECK(zone && error.code == DNSP_OK);
    dnsp_zone_list *zones = dnsp_zones_list(client, &error);
    CHECK(zones && error.code == DNSP_OK);
    dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "@", &error);
    CHECK(nodes && error.code == DNSP_OK);
    CHECK(talloc_total_blocks(client) == 1);
    talloc_free(client);

    const dnsp_record *entry = dnsp_record_list_get(records, 0, &error);
    CHECK(entry && error.code == DNSP_OK);
    dnsp_record_view view;
    dnsp_record_get(entry, &view, &error);
    CHECK(strcmp(view.data.a.address, "192.0.2.10") == 0);
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(entry, &error);
    CHECK(metadata && error.code == DNSP_OK && metadata->available == 1);
    CHECK(metadata->flags == DNSP_RECORD_RANK_ZONE && metadata->timestamp == 1234567);
    CHECK(strcmp(dnsp_zone_get_info(zone, &error).name, "example.org") == 0);
    CHECK(dnsp_zone_list_count(zones) == 2);
    CHECK(strcmp(dnsp_zone_list_get(zones, 1, &error).name, "2.0.192.in-addr.arpa") == 0);
    dnsp_node_info child = dnsp_node_list_get(nodes, 0, &error);
    CHECK(strcmp(child.name, "child") == 0 && child.child_count == 1 && child.record_count == 1);
    CHECK(dnsp_record_list_get(records, 1, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    dnsp_record_set((dnsp_record *)entry, &view, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    dnsp_record_free((dnsp_record *)entry);
    dnsp_record_get(entry, &view, &error);
    CHECK(error.code == DNSP_OK);

    dnsp_record_list_free(records);
    dnsp_zone_free(zone);
    dnsp_zone_list_free(zones);
    dnsp_node_list_free(nodes);
}

static void malformed_lists(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    const size_t blocks = talloc_total_blocks(NULL);

    const enum mock_reply_kind replies[] = {REPLY_NULL_RECORDS, REPLY_MISSING_NODES,
        REPLY_MISSING_RECORDS, REPLY_INVALID_TXT, REPLY_MULTIPLE_NODES};
    for (size_t i = 0; i < ARRAY_SIZE(replies); ++i) {
        mock.reply = replies[i];
        CHECK(dnsp_records_list(client, "example.org", "host", DNSP_TYPE_ALL, &error) == NULL);
        CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
        CHECK(talloc_total_blocks(NULL) == blocks);
    }
    mock.reply = REPLY_MISSING_ZONE_NAME;
    CHECK(dnsp_zone_query(client, "example.org", &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
    mock.reply = REPLY_MISSING_ZONES;
    CHECK(dnsp_zones_list(client, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
    CHECK(talloc_total_blocks(NULL) == blocks);
    talloc_free(client);
}

static void empty_results(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.reply = REPLY_EMPTY;
    dnsp_record_list *records = dnsp_records_list(client, "example.org", "host", DNSP_TYPE_A, &error);
    CHECK(records && error.code == DNSP_OK && dnsp_record_list_count(records) == 0);
    CHECK(dnsp_record_list_get(records, 0, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "@", &error);
    CHECK(nodes && error.code == DNSP_OK && dnsp_node_list_count(nodes) == 0);
    dnsp_zone_list *zones = dnsp_zones_list(client, &error);
    CHECK(zones && error.code == DNSP_OK && dnsp_zone_list_count(zones) == 0);
    dnsp_record_list_free(records);
    dnsp_node_list_free(nodes);
    dnsp_zone_list_free(zones);
    talloc_free(client);
}

static void record_metadata(void)
{
    dnsp_record *record = address_record();
    dnsp_error error;
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && error.code == DNSP_OK && metadata->available == 0);
    CHECK(metadata->flags == 0 && metadata->timestamp == 0);

    struct DNS_RPC_RECORD raw = {0};
    raw.wType = DNS_TYPE_A;
    raw.data.ipv4 = "192.0.2.20";
    raw.dwFlags = DNSP_RECORD_RANK_NS_GLUE | DNSP_RECORD_FLAG_ZONE_ROOT | 0x10000;
    raw.dwTimeStamp = 1234567;
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && error.code == DNSP_OK && metadata->available == 1);
    CHECK((metadata->flags & DNSP_RECORD_RANK_MASK) == DNSP_RECORD_RANK_NS_GLUE);
    CHECK(metadata->flags == raw.dwFlags && metadata->timestamp == raw.dwTimeStamp);

    dnsp_record_view view;
    dnsp_record_get(record, &view, &error);
    dnsp_record *copy = dnsp_record_create(&view, &error);
    CHECK(copy && error.code == DNSP_OK);
    const dnsp_record_metadata *local = dnsp_record_get_metadata(copy, &error);
    CHECK(local && local->available == 0 && local->flags == 0 && local->timestamp == 0);
    dnsp_record_free(copy);
    dnsp_record_set(record, &view, &error);
    CHECK(error.code == DNSP_OK);
    metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata->available == 0 && metadata->flags == 0 && metadata->timestamp == 0);

    raw.dwFlags = raw.dwTimeStamp = 0;
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata->available == 1 && metadata->flags == 0 && metadata->timestamp == 0);
    CHECK(mock.enum_calls == 0 && mock.query_calls == 0 && mock.updates == 0);
    dnsp_record_free(record);
}

static void record_metadata_failures(void)
{
    dnsp_record *record = address_record();
    dnsp_error error;
    struct DNS_RPC_RECORD raw = {0};
    raw.wType = DNS_TYPE_A;
    raw.data.ipv4 = "192.0.2.10";
    raw.dwFlags = DNSP_RECORD_RANK_ZONE;
    raw.dwTimeStamp = 1234567;
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    const dnsp_record_metadata before = *dnsp_record_get_metadata(record, &error);
    const size_t blocks = talloc_total_blocks(record);

    dnsp_record_view invalid = {0};
    invalid.type = DNSP_TYPE_A;
    invalid.data.a.address = "invalid";
    dnsp_record_set(record, &invalid, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(record->metadata.available == before.available && record->metadata.flags == before.flags);
    CHECK(record->metadata.timestamp == before.timestamp);

    raw.wType = DNS_TYPE_TXT;
    memset(&raw.data, 0, sizeof(raw.data));
    raw.data.txt.count = 1;
    CHECK(!dnsp_record_from_rpc(record, &raw, &error));
    CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE && record->metadata.available == 1);
    CHECK(record->metadata.flags == before.flags && record->metadata.timestamp == before.timestamp);

    raw.wType = DNS_TYPE_CNAME;
    raw.data.name.str = "Target.Example.ORG";
    raw.dwFlags = DNSP_RECORD_FLAG_AUTH_ZONE_ROOT;
    raw.dwTimeStamp = 7654321;
    bool succeeded = false;
    unsigned failed = 0;
    for (long allocation = 0; allocation < 32; ++allocation) {
        CHECK(dnsp_error_begin(&error));
        fail_after = allocation;
        bool ok = dnsp_record_from_rpc(record, &raw, &error);
        fail_after = -1;
        if (ok) {
            CHECK(error.code == DNSP_OK);
            CHECK(record->metadata.flags == raw.dwFlags && record->metadata.timestamp == raw.dwTimeStamp);
            succeeded = true;
            break;
        }
        CHECK(error.code == DNSP_ERROR_NO_MEMORY && talloc_total_blocks(record) == blocks);
        CHECK(record->metadata.available == 1 && record->metadata.flags == before.flags);
        CHECK(record->metadata.timestamp == before.timestamp);
        ++failed;
    }
    CHECK(succeeded && failed >= 2);

    dnsp_record_free(record);
}

static void record_metadata_writes(void)
{
    dnsp_client *client = client_new();
    dnsp_record *record = address_record();
    dnsp_error error;
    struct DNS_RPC_RECORD raw = {0};
    raw.wType = DNS_TYPE_A;
    raw.data.ipv4 = "192.0.2.10";
    raw.dwFlags = DNSP_RECORD_RANK_ZONE | DNSP_RECORD_FLAG_ZONE_ROOT;
    raw.dwTimeStamp = 1234567;
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    mock.check_metadata_writes = true;

    dnsp_record_add(client, "example.org", "host", record, &error);
    CHECK(error.code == DNSP_OK);
    dnsp_record_update(client, "example.org", "host", record, record, &error);
    CHECK(error.code == DNSP_OK);
    dnsp_record_update_ttl(client, "example.org", "host", record, 600, &error);
    CHECK(error.code == DNSP_OK);
    dnsp_record_delete(client, "example.org", "host", record, &error);
    CHECK(error.code == DNSP_OK && mock.updates == 4);
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && metadata->available == 1);
    CHECK(metadata->flags == raw.dwFlags && metadata->timestamp == raw.dwTimeStamp);

    dnsp_record_free(record);
    talloc_free(client);
}

static void check_zone_addresses(const dnsp_zone_properties *properties)
{
    const dnsp_address_list *lists[] = {&properties->transfer.masters,
        &properties->transfer.secondaries, &properties->transfer.notify_servers,
        &properties->aging.scavenge_servers, &properties->transfer.local_masters};

    for (size_t i = 0; i < ARRAY_SIZE(lists); ++i) {
        char v4[32], v6[32];
        snprintf(v4, sizeof(v4), "192.0.2.%zu", i + 1);
        snprintf(v6, sizeof(v6), "2001:db8::%zu", i + 1);
        CHECK(lists[i]->count == 2 && lists[i]->addresses != NULL);
        CHECK(strcmp(lists[i]->addresses[0], v4) == 0);
        CHECK(strcmp(lists[i]->addresses[1], v6) == 0);
    }
}

static void zone_properties(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.zone_properties = true;
    dnsp_zone *zone = dnsp_zone_query(client, "Example.ORG.", &error);
    CHECK(zone && error.code == DNSP_OK && mock.query_calls == 1);
    const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
    CHECK(p && error.code == DNSP_OK && p == &zone->properties);
    CHECK(error.source == DNSP_ERROR_SOURCE_NONE && error.native_code == 0 && !error.message[0]);
    CHECK(p->rpc_structure_version == 2);
    CHECK(p->directory_partition_flags == (DNSP_DP_AUTOCREATED | DNSP_DP_DOMAIN_DEFAULT |
        DNSP_DP_ENLISTED | 0x80000000u));
    CHECK(p->aging.enabled == 1);
    CHECK(p->aging.no_refresh_interval_hours == 168 && p->aging.refresh_interval_hours == 72);
    CHECK(p->aging.available_for_scavenge_time_hours == 31);
    CHECK(p->transfer.policy == DNSP_ZONE_TRANSFER_DISABLED);
    CHECK(p->transfer.notify_policy == DNSP_ZONE_NOTIFY_LIST_ONLY);
    CHECK(p->forwarding.timeout_seconds == 12 && p->forwarding.is_slave == 1);
    CHECK(p->storage.is_auto_created == 1 && p->storage.uses_wins == 1 && p->storage.uses_nbstat == 1);
    CHECK(strcmp(p->storage.data_file, "example.org.dns") == 0);
    CHECK(p->status.last_successful_soa_check == 123 && p->status.last_successful_transfer == 456);
    CHECK(p->status.last_transfer_attempt == 789 && p->status.last_transfer_result == 9002);
    CHECK(p->status.is_queued_for_background_load == 1 && p->status.is_background_loading == 1);
    check_zone_addresses(p);

    dnsp_zone *other = dnsp_zone_query(client, "other.org", &error);
    CHECK(other && error.code == DNSP_OK);
    const dnsp_zone_properties *q = dnsp_zone_get_properties(other, &error);
    CHECK(q && q != p && q->storage.data_file != p->storage.data_file);
    CHECK(q->transfer.masters.addresses != p->transfer.masters.addresses);
    CHECK(dnsp_zone_properties_equal(p, q));
    dnsp_zone_free(other);
    talloc_free(client);
    check_zone_addresses(p);
    CHECK(strcmp(p->storage.data_file, "example.org.dns") == 0);
    dnsp_zone_info info = dnsp_zone_get_info(zone, &error);
    CHECK(error.code == DNSP_OK && strcmp(info.name, "example.org") == 0);
    CHECK(strcmp(info.directory_dn, "DC=example.org,CN=MicrosoftDNS") == 0);
    CHECK(info.update_mode == DNSP_ZONE_UPDATES_SECURE && mock.query_calls == 2);
    CHECK(dnsp_zone_get_properties(NULL, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(dnsp_zone_get_properties(zone, NULL) == NULL);
    CHECK(dnsp_zone_get_properties(zone, &error) == p && error.code == DNSP_OK);
    dnsp_zone_free(zone);
}

static void comparison_local(void)
{
    const char *servers[] = {"192.0.2.1", "2001:db8::1"};
    const dnsp_zone_info a = {.name = "example.org", .directory_partition = "Example.ORG."};
    const dnsp_zone_info b = {.name = "EXAMPLE.ORG.", .directory_partition = "example.org"};
    const dnsp_zone_properties properties = {.transfer.masters = {2, servers}};
    const dnsp_node_info node = {"www", 1, 0};
    const dnsp_record_metadata metadata = {1, DNSP_RECORD_RANK_ZONE, 123};

    fail_after = 0;
    CHECK(dnsp_name_equal(a.name, b.name));
    CHECK(dnsp_zone_info_equal(&a, &b));
    CHECK(dnsp_zone_properties_equal(&properties, &properties));
    CHECK(dnsp_node_info_equal(&node, &node));
    CHECK(dnsp_record_metadata_equal(&metadata, &metadata));
    CHECK(fail_after == 0);
    fail_after = -1;

    CHECK(mock.query_calls == 0 && mock.enum_calls == 0 && mock.updates == 0 && mock.operations == 0);
}

static void zone_empty_properties(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
    CHECK(zone && error.code == DNSP_OK);
    const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
    CHECK(p && error.code == DNSP_OK);
    CHECK(p->storage.data_file == NULL && p->rpc_structure_version == 0);
    CHECK(p->transfer.masters.count == 0 && p->transfer.masters.addresses == NULL);
    CHECK(p->transfer.secondaries.count == 0 && p->transfer.secondaries.addresses == NULL);
    CHECK(p->transfer.notify_servers.count == 0 && p->transfer.notify_servers.addresses == NULL);
    CHECK(p->transfer.local_masters.count == 0 && p->transfer.local_masters.addresses == NULL);
    CHECK(p->aging.scavenge_servers.count == 0 && p->aging.scavenge_servers.addresses == NULL);
    CHECK(p->transfer.policy == DNSP_ZONE_TRANSFER_ANY);
    CHECK(p->transfer.notify_policy == DNSP_ZONE_NOTIFY_DISABLED);
    CHECK(p->aging.enabled == 0 && p->status.is_background_loading == 0);
    dnsp_zone_free(zone);

    mock.zone_properties = true;
    mock.address_kind = ADDRESS_EMPTY;
    for (unsigned i = 0; i < ZONE_ADDRESS_LIST_COUNT; ++i) {
        mock.address_list = (enum zone_address_slot)i;
        zone = dnsp_zone_query(client, "example.org", &error);
        CHECK(zone && error.code == DNSP_OK);
        p = dnsp_zone_get_properties(zone, &error);
        CHECK(p && error.code == DNSP_OK);
        const dnsp_address_list *lists[] = {&p->transfer.masters, &p->transfer.secondaries,
            &p->transfer.notify_servers, &p->aging.scavenge_servers, &p->transfer.local_masters};
        CHECK(lists[i]->count == 0 && lists[i]->addresses == NULL);
        dnsp_zone_free(zone);
    }

    talloc_free(client);
}

static void zone_address_families(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.zone_properties = true;

    const struct { enum mock_address_kind kind; const char *expected; } cases[] = {
        {ADDRESS_IPV4_ONLY, "192.0.2.1"},
        {ADDRESS_IPV6_ONLY, "2001:db8::1"},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        mock.address_kind = cases[i].kind;
        dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
        CHECK(zone && error.code == DNSP_OK);
        const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
        CHECK(p && error.code == DNSP_OK);
        CHECK(p->transfer.masters.count == 1);
        CHECK(strcmp(p->transfer.masters.addresses[0], cases[i].expected) == 0);
        dnsp_zone_free(zone);
    }

    talloc_free(client);
}

static void zone_property_policies(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.zone_properties = true;
    const struct {
        enum DNS_ZONE_SECONDARY_SECURITY input;
        dnsp_zone_transfer_policy expected;
    } transfers[] = {
        {DNS_ZONE_SECSECURE_NO_SECURITY, DNSP_ZONE_TRANSFER_ANY},
        {DNS_ZONE_SECSECURE_NS_ONLY, DNSP_ZONE_TRANSFER_NS_ONLY},
        {DNS_ZONE_SECSECURE_LIST_ONLY, DNSP_ZONE_TRANSFER_LIST_ONLY},
        {DNS_ZONE_SECSECURE_NO_XFER, DNSP_ZONE_TRANSFER_DISABLED},
    };
    const struct {
        enum DNS_ZONE_NOTIFY_LEVEL input;
        dnsp_zone_notify_policy expected;
    } notifications[] = {
        {DNS_ZONE_NOTIFY_OFF, DNSP_ZONE_NOTIFY_DISABLED},
        {DNS_ZONE_NOTIFY_ALL_SECONDARIES, DNSP_ZONE_NOTIFY_ALL_SECONDARIES},
        {DNS_ZONE_NOTIFY_LIST_ONLY, DNSP_ZONE_NOTIFY_LIST_ONLY},
    };

    mock.override_zone_policies = true;
    mock.notify_policy = DNS_ZONE_NOTIFY_LIST_ONLY;
    for (size_t i = 0; i < ARRAY_SIZE(transfers); ++i) {
        mock.transfer_policy = transfers[i].input;
        dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
        CHECK(zone && error.code == DNSP_OK);
        const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
        CHECK(p && error.code == DNSP_OK);
        CHECK(p->transfer.policy == transfers[i].expected);
        CHECK(p->transfer.notify_policy == DNSP_ZONE_NOTIFY_LIST_ONLY);
        dnsp_zone_free(zone);
    }

    mock.transfer_policy = DNS_ZONE_SECSECURE_NO_XFER;
    for (size_t i = 0; i < ARRAY_SIZE(notifications); ++i) {
        mock.notify_policy = notifications[i].input;
        dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
        CHECK(zone && error.code == DNSP_OK);
        const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
        CHECK(p && error.code == DNSP_OK);
        CHECK(p->transfer.policy == DNSP_ZONE_TRANSFER_DISABLED);
        CHECK(p->transfer.notify_policy == notifications[i].expected);
        dnsp_zone_free(zone);
    }

    /* Out-of-range protocol inputs, not indexes into the known-policy tables. */
    mock.transfer_policy = (enum DNS_ZONE_SECONDARY_SECURITY)999;
    mock.notify_policy = (enum DNS_ZONE_NOTIFY_LEVEL)999;
    dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
    CHECK(zone && error.code == DNSP_OK);
    const dnsp_zone_properties *p = dnsp_zone_get_properties(zone, &error);
    CHECK(p && error.code == DNSP_OK);
    CHECK(p->transfer.policy == DNSP_ZONE_TRANSFER_UNKNOWN);
    CHECK(p->transfer.notify_policy == DNSP_ZONE_NOTIFY_UNKNOWN);

    dnsp_zone_free(zone);
    talloc_free(client);
}

static void zone_malformed_properties(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.zone_properties = true;
    const size_t blocks = talloc_total_blocks(NULL);

    const enum mock_address_kind malformed[] = {ADDRESS_COUNT_MISMATCH, ADDRESS_MISSING_ARRAY,
        ADDRESS_UNKNOWN_FAMILY, ADDRESS_FAMILY_MISMATCH, ADDRESS_BAD_FAMILY_ENCODING};
    for (unsigned i = 0; i < ZONE_ADDRESS_LIST_COUNT; ++i) {
        mock.address_list = (enum zone_address_slot)i;
        for (size_t j = 0; j < ARRAY_SIZE(malformed); ++j) {
            mock.address_kind = malformed[j];
            CHECK(dnsp_zone_query(client, "example.org", &error) == NULL);
            CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
            CHECK(talloc_total_blocks(NULL) == blocks);
        }
    }

    talloc_free(client);
}

static void zone_allocation_failures(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.zone_properties = true;
    const size_t blocks = talloc_total_blocks(NULL);
    bool succeeded = false;
    unsigned failed = 0;

    for (long allocation = 0; allocation < 128; ++allocation) {
        fail_after = allocation;
        dnsp_zone *zone = dnsp_zone_query(client, "example.org", &error);
        fail_after = -1;
        if (zone) {
            CHECK(error.code == DNSP_OK);
            check_zone_addresses(dnsp_zone_get_properties(zone, &error));
            dnsp_zone_free(zone);
            succeeded = true;
            break;
        }
        CHECK(error.code == DNSP_ERROR_NO_MEMORY);
        CHECK(talloc_total_blocks(NULL) == blocks);
        ++failed;
    }
    CHECK(succeeded && failed >= 20);

    talloc_free(client);
}

static void node_counts(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.node_counts = true;

    const struct { uint16_t records; uint32_t children; } cases[] = {
        {7, 0}, {7, 13}, {0, 0}, {0, 13}, {1, UINT32_MAX},
    };
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        mock.record_count = cases[i].records;
        mock.child_count = cases[i].children;
        mock.children = cases[i].children != 0;
        mock.enum_calls = 0;

        dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "branch", &error);
        CHECK(nodes && error.code == DNSP_OK);
        CHECK(mock.enum_calls == (cases[i].children ? 2 : 1));
        dnsp_node_info child = dnsp_node_list_get(nodes, 0, &error);
        CHECK(error.code == DNSP_OK && strcmp(child.name, "child.branch") == 0);
        CHECK(child.record_count == cases[i].records);
        CHECK(child.child_count == cases[i].children);
        child = dnsp_node_list_get(nodes, 1, &error);
        CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
        CHECK(child.name == NULL && child.record_count == 0 && child.child_count == 0);
        dnsp_node_list_free(nodes);
    }

    talloc_free(client);
}

static void node_count_failure(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.children = true;
    mock.fail_enum = 2;
    size_t blocks = talloc_total_blocks(NULL);

    CHECK(dnsp_nodes_list(client, "example.org", "@", &error) == NULL);
    CHECK(error.code == DNSP_ERROR_ACCESS_DENIED && mock.enum_calls == 2);
    CHECK(talloc_total_blocks(NULL) == blocks);

    talloc_free(client);
}

static void node_count_types(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.children = true;
    mock.override_own_reply = true;
    mock.own_reply = REPLY_UNSUPPORTED_RECORD;

    dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "@", &error);
    CHECK(nodes && error.code == DNSP_OK && mock.enum_calls == 2);
    dnsp_node_info child = dnsp_node_list_get(nodes, 0, &error);
    CHECK(error.code == DNSP_OK && child.record_count == 1 && child.child_count == 1);
    dnsp_node_list_free(nodes);

    CHECK(dnsp_records_list(client, "example.org", "child", DNSP_TYPE_ALL, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);
    talloc_free(client);
}

static void node_count_replies(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    const enum mock_reply_kind malformed[] = {REPLY_NULL_RECORDS, REPLY_MISSING_NODES,
        REPLY_MISSING_RECORDS, REPLY_MULTIPLE_NODES};
    const size_t blocks = talloc_total_blocks(NULL);
    mock.children = true;
    mock.override_own_reply = true;

    for (size_t i = 0; i < ARRAY_SIZE(malformed); ++i) {
        mock.own_reply = malformed[i];
        CHECK(dnsp_nodes_list(client, "example.org", "@", &error) == NULL);
        CHECK(error.code == DNSP_ERROR_INVALID_RESPONSE);
        CHECK(talloc_total_blocks(NULL) == blocks);
    }

    mock.own_reply = REPLY_EMPTY;
    dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "@", &error);
    CHECK(nodes && error.code == DNSP_OK);
    dnsp_node_info child = dnsp_node_list_get(nodes, 0, &error);
    CHECK(error.code == DNSP_OK && child.record_count == 0 && child.child_count == 1);
    dnsp_node_list_free(nodes);
    CHECK(talloc_total_blocks(NULL) == blocks);
    talloc_free(client);
}

static void zone_delete_types(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    const struct {
        uint32_t type;
        bool integrated;
        const char *name;
        dnsp_status expected;
    } cases[] = {
        {DNS_ZONE_TYPE_CACHE, true, ".", DNSP_ERROR_NOT_SUPPORTED},
        {DNS_ZONE_TYPE_SECONDARY_CACHE, true, "cache.example.org", DNSP_ERROR_NOT_SUPPORTED},
        {DNS_ZONE_TYPE_PRIMARY, false, "example.org", DNSP_ERROR_NOT_SUPPORTED},
        {DNS_ZONE_TYPE_PRIMARY, true, "example.org", DNSP_OK},
        {DNS_ZONE_TYPE_PRIMARY, true, ".", DNSP_OK},
    };
    const size_t blocks = talloc_total_blocks(NULL);

    mock.override_zone_type = true;
    for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
        mock.zone_type = cases[i].type;
        mock.non_ds_zone = !cases[i].integrated;
        mock.operations = 0;

        dnsp_zone_delete(client, cases[i].name, &error);
        CHECK(error.code == cases[i].expected);
        CHECK(mock.operations == (cases[i].expected == DNSP_OK ? 1u : 0u));
        CHECK(talloc_total_blocks(NULL) == blocks);
    }

    talloc_free(client);
}

static void unsupported_writes(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    const dnsp_record_type types[] = {DNSP_TYPE_NS, DNSP_TYPE_SOA};

    for (size_t i = 0; i < ARRAY_SIZE(types); ++i) {
        dnsp_record_view view = {0};
        view.type = types[i];
        if (view.type == DNSP_TYPE_NS) {
            view.data.ns.target = "ns.example.org.";
        } else {
            view.data.soa.primary_server = "ns.example.org.";
            view.data.soa.administrator = "hostmaster.example.org.";
        }
        dnsp_record *record = dnsp_record_create(&view, &error);
        CHECK(record && error.code == DNSP_OK);
        dnsp_record_add(client, "example.org", "@", record, &error);
        CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);
        dnsp_record_update_ttl(client, "example.org", "@", record, 123, &error);
        CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);
        dnsp_record_rename_request request = {"example.org", "old", "new", record};
        dnsp_record_rename_result result = dnsp_record_rename(client, &request, &error);
        CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);
        CHECK(result.add_new.state == DNSP_STEP_NOT_STARTED);
        dnsp_record_free(record);
    }
    CHECK(mock.updates == 0 && mock.operations == 0);
    talloc_free(client);
}

static void compound_owner_names(void)
{
    dnsp_client *client = client_new();
    dnsp_record *record = address_record();
    dnsp_error error;
    dnsp_record_rename_request rename = {"example.org", "old.example.org.example.org.",
        "new.example.org.example.org.", record};
    mock.expected_enum_owner = "old.example.org";
    mock.expected_add_owner = "new.example.org";
    mock.expected_delete_owner = "old.example.org";

    // The source has TTL 300. Matching ignores the requested destination TTL.
    record->value.ttl_seconds = 600;
    dnsp_record_rename_result renamed = dnsp_record_rename(client, &rename, &error);
    CHECK(error.code == DNSP_OK);
    CHECK(renamed.add_new.state == DNSP_STEP_SUCCEEDED && renamed.delete_old.state == DNSP_STEP_SUCCEEDED);
    CHECK(mock.updates == 2);

    mock.expected_enum_owner = NULL;
    mock.expected_add_owner = "host.example.org";
    mock.expected_ptr_target = "host.example.org.example.org.";
    mock.updates = 0;
    dnsp_address_ptr_request request = {"example.org", "host.example.org.example.org.", record, NULL};
    dnsp_address_ptr_result pair = dnsp_address_ptr_create(client, &request, &error);
    CHECK(error.code == DNSP_OK);
    CHECK(pair.address.state == DNSP_STEP_SUCCEEDED && pair.ptr.state == DNSP_STEP_SUCCEEDED);
    CHECK(mock.updates == 2);

    dnsp_record_free(record);
    talloc_free(client);
}

static void node_owner_names(void)
{
    dnsp_client *client = client_new();
    dnsp_error error;
    mock.expected_enum_owner = "branch.example.org";

    dnsp_node_list *nodes = dnsp_nodes_list(client, "example.org", "branch.example.org.example.org.", &error);
    CHECK(nodes && error.code == DNSP_OK);
    dnsp_node_info child = dnsp_node_list_get(nodes, 0, &error);
    CHECK(error.code == DNSP_OK && strcmp(child.name, "child.branch.example.org") == 0);

    dnsp_node_list_free(nodes);
    talloc_free(client);
}

static void compound_stop(void)
{
    dnsp_client *client = client_new();
    dnsp_record *record = address_record();
    dnsp_error error;
    dnsp_record_rename_request request = {"example.org", "old", "new", record};

    mock.fail_update = 1;
    dnsp_record_rename_result result = dnsp_record_rename(client, &request, &error);
    CHECK(error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(result.add_new.state == DNSP_STEP_FAILED);
    CHECK(result.delete_old.state == DNSP_STEP_NOT_STARTED);
    CHECK(mock.updates == 1);
    mock.updates = 0;
    mock.fail_update = 0;
    mock.unknown_update = 1;
    result = dnsp_record_rename(client, &request, &error);
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(result.add_new.state == DNSP_STEP_OUTCOME_UNKNOWN);
    CHECK(result.delete_old.state == DNSP_STEP_NOT_STARTED);
    CHECK(mock.updates == 1);

    mock.updates = 0;
    dnsp_address_ptr_request pair_request = {"example.org", "host", record, NULL};
    dnsp_address_ptr_result pair = dnsp_address_ptr_create(client, &pair_request, &error);
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(pair.address.state == DNSP_STEP_OUTCOME_UNKNOWN);
    CHECK(pair.ptr.state == DNSP_STEP_NOT_STARTED && mock.updates == 1);

    mock.fail_operation = 1;
    dnsp_zone_create_options create = {0};
    create.name = "example.org";
    dnsp_zone_create_result created = dnsp_zone_create(client, &create, &error);
    CHECK(error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(created.create.state == DNSP_STEP_FAILED);
    CHECK(created.configure_updates.state == DNSP_STEP_NOT_STARTED && mock.operations == 1);

    dnsp_record_free(record);
    talloc_free(client);
}

static void compound_partial(void)
{
    dnsp_client *client = client_new();
    dnsp_record *record = address_record();
    dnsp_error error;
    dnsp_record_rename_request rename = {"example.org", "old", "new", record};

    mock.fail_update = 2;
    dnsp_record_rename_result renamed = dnsp_record_rename(client, &rename, &error);
    CHECK(error.code == DNSP_ERROR_PARTIAL_SUCCESS);
    CHECK(renamed.add_new.state == DNSP_STEP_SUCCEEDED);
    CHECK(renamed.delete_old.error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(mock.updates == 2);

    mock.updates = 0;
    dnsp_address_ptr_request request = {"example.org", "host", record, NULL};
    dnsp_address_ptr_result pair = dnsp_address_ptr_create(client, &request, &error);
    CHECK(error.code == DNSP_ERROR_PARTIAL_SUCCESS);
    CHECK(pair.address.state == DNSP_STEP_SUCCEEDED && pair.ptr.state == DNSP_STEP_FAILED);
    CHECK(pair.ptr.error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(mock.updates == 2);

    mock.updates = 0;
    mock.fail_update = 0;
    mock.unknown_update = 2;
    pair = dnsp_address_ptr_create(client, &request, &error);
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(pair.address.state == DNSP_STEP_SUCCEEDED);
    CHECK(pair.ptr.state == DNSP_STEP_OUTCOME_UNKNOWN && mock.updates == 2);

    mock.fail_operation = 2;
    dnsp_zone_create_options create = {0};
    create.name = "example.org";
    dnsp_zone_create_result created = dnsp_zone_create(client, &create, &error);
    CHECK(error.code == DNSP_ERROR_PARTIAL_SUCCESS);
    CHECK(created.create.state == DNSP_STEP_SUCCEEDED);
    CHECK(created.configure_updates.error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(mock.operations == 2);

    dnsp_record_free(record);
    talloc_free(client);
}



int main(int argc, char **argv)
{
    const struct { const char *name; void (*run)(void); } cases[] = {
        {"names_normalization", names_normalization},
        {"names_owners", names_owners},
        {"names_locales", names_locales},
        {"names_reverse", names_reverse},
        {"conversions_encode", conversions_encode},
        {"conversions_decode", conversions_decode},
        {"malformed_rpc", malformed_rpc},
        {"allocation_stability", allocation_stability},
        {"allocation_failures", allocation_failures},
        {"result_lifetime", result_lifetime},
        {"malformed_lists", malformed_lists},
        {"empty_results", empty_results},
        {"node_counts", node_counts},
        {"node_count_failure", node_count_failure},
        {"node_count_types", node_count_types},
        {"node_count_replies", node_count_replies},
        {"zone_delete_types", zone_delete_types},
        {"zone_properties", zone_properties},
        {"comparison_local", comparison_local},
        {"zone_empty_properties", zone_empty_properties},
        {"zone_address_families", zone_address_families},
        {"zone_property_policies", zone_property_policies},
        {"zone_malformed_properties", zone_malformed_properties},
        {"zone_allocation_failures", zone_allocation_failures},
        {"record_metadata", record_metadata},
        {"record_metadata_failures", record_metadata_failures},
        {"record_metadata_writes", record_metadata_writes},
        {"unsupported_writes", unsupported_writes},
        {"compound_stop", compound_stop},
        {"compound_owner_names", compound_owner_names},
        {"node_owner_names", node_owner_names},
        {"compound_partial", compound_partial},
    };

    if (argc == 2) {
        for (size_t i = 0; i < ARRAY_SIZE(cases); ++i) {
            if (strcmp(argv[1], cases[i].name) == 0) {
                /* Samba's shared charset state is process-owned, not a result. */
                CHECK(strncasecmp_m("A", "a", 1) == 0);
                talloc_enable_null_tracking();
                const size_t blocks = talloc_total_blocks(NULL);
                cases[i].run();
                CHECK(talloc_total_blocks(NULL) == blocks);
                talloc_disable_null_tracking();
                return 0;
            }
        }
    }

    fprintf(stderr, "Usage: dnsp_test_internal CASE (see ctest -N)\n");
    return 2;
}
