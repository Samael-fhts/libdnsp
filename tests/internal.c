/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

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
    unsigned malformed;
    bool children;
} mock;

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
    CHECK(dnsp_error_begin(error));
    *out = NULL;
    if (mock.malformed == 1) {
        return true;
    }

    struct DNS_RPC_RECORDS_ARRAY *raw = talloc_zero(ctx, struct DNS_RPC_RECORDS_ARRAY);
    CHECK(raw != NULL);
    *out = raw;
    if (mock.malformed == 8) {
        return true;
    }
    raw->count = mock.malformed == 5 ? 2 : 1;
    if (mock.malformed == 2) {
        return true;
    }
    raw->rec = talloc_zero_array(raw, struct DNS_RPC_RECORDS, raw->count);
    CHECK(raw->rec != NULL);
    raw->rec[0].dnsNodeName.str = talloc_strdup(raw, "child");
    CHECK(raw->rec[0].dnsNodeName.str != NULL);
    raw->rec[0].wRecordCount = 1;
    raw->rec[0].dwChildCount = mock.children && (flags & DNS_RPC_VIEW_ONLY_CHILDREN) ? 1 : 0;
    if (mock.malformed == 3) {
        return true;
    }
    raw->rec[0].records = talloc_zero(raw, struct DNS_RPC_RECORD);
    CHECK(raw->rec[0].records != NULL);
    raw->rec[0].records[0].wType = mock.malformed == 4 ? DNS_TYPE_TXT : DNS_TYPE_A;
    raw->rec[0].records[0].dwTtlSeconds = 300;
    if (mock.malformed == 4) {
        raw->rec[0].records[0].data.txt.count = 1;
    } else {
        raw->rec[0].records[0].data.ipv4 = talloc_strdup(raw, "192.0.2.10");
        CHECK(raw->rec[0].records[0].data.ipv4 != NULL);
    }
    return true;
}

bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error)
{
    (void)client;
    CHECK(strcmp(operation, "ZoneInfo") == 0);
    CHECK(dnsp_error_begin(error));
    *type = DNSSRV_TYPEID_ZONE_INFO;
    data->ZoneInfo = talloc_zero(ctx, struct DNS_RPC_ZONE_INFO_LONGHORN);
    CHECK(data->ZoneInfo != NULL);
    if (mock.malformed == 6) {
        return true;
    }
    data->ZoneInfo->pszZoneName = talloc_strdup(data->ZoneInfo, zone);
    data->ZoneInfo->pszDpFqdn = talloc_strdup(data->ZoneInfo, "DomainDnsZones.example.org");
    CHECK(data->ZoneInfo->pszZoneName && data->ZoneInfo->pszDpFqdn);
    data->ZoneInfo->dwZoneType = DNS_ZONE_TYPE_PRIMARY;
    data->ZoneInfo->fUseDatabase = 1;
    data->ZoneInfo->fReverse = strstr(zone, "arpa") != NULL;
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
    if (mock.malformed == 8) {
        return true;
    }
    data->ZoneList->dwZoneCount = 2;
    if (mock.malformed == 7) {
        return true;
    }
    data->ZoneList->ZoneArray = talloc_zero_array(data->ZoneList, struct DNS_RPC_ZONE_DOTNET *, 2);
    CHECK(data->ZoneList->ZoneArray != NULL);
    const char *names[] = {"0.192.in-addr.arpa", "2.0.192.in-addr.arpa"};
    for (size_t i = 0; i < 2; ++i) {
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
    if (add && add->rec.wType == DNS_TYPE_PTR) {
        CHECK(strcmp(zone, "2.0.192.in-addr.arpa") == 0);
        CHECK(strcmp(owner, "10") == 0);
        CHECK(strcmp(add->rec.data.ptr.str, "host.example.org.") == 0);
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
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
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
        {".", "WWW.Example.Org.", "www.example.org"},
        {".", ".", "@"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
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



int main(int argc, char **argv)
{
    const struct { const char *name; void (*run)(void); } cases[] = {
        {"names_normalization", names_normalization},
        {"names_owners", names_owners},
        {"names_reverse", names_reverse},
        {"conversions_encode", conversions_encode},
        {"conversions_decode", conversions_decode},
        {"malformed_rpc", malformed_rpc},
    };

    if (argc == 2) {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            if (strcmp(argv[1], cases[i].name) == 0) {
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
