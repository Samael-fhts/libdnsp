/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <gen_ndr/ndr_dnsserver.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *fixture_path;

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s (fixture: %s)\n", \
                    __FILE__, __LINE__, #condition, fixture_path); \
            abort(); \
        } \
    } while (0)



/* Expectations are explicit, not computed with the decoder under test. */
enum record_id {
    RECORD_A, RECORD_AAAA, RECORD_CNAME, RECORD_PTR, RECORD_MX,
    RECORD_SRV, RECORD_TXT, RECORD_NS, RECORD_SOA, RECORD_TXT_LONG,
    RECORD_COUNT
};

struct record_case {
    const char *name;
    dnsp_record_view value;
};

static const dnsp_txt_string txt_parts[] = {
    {"first", 5}, {"", 0}, {"third part", 10}
};
static char long_txt[256];
static const dnsp_txt_string long_txt_parts[] = {{long_txt, 255}};

static const struct record_case record_cases[RECORD_COUNT] = {
    [RECORD_A] = {
        "record_a", {.type = DNSP_TYPE_A, .ttl_seconds = 300,
                     .data.a = {.address = "192.0.2.10"}}
    },
    [RECORD_AAAA] = {
        "record_aaaa", {.type = DNSP_TYPE_AAAA, .ttl_seconds = 301,
                        .data.aaaa = {.address = "2001:db8::1"}}
    },
    [RECORD_CNAME] = {
        "record_cname", {.type = DNSP_TYPE_CNAME, .ttl_seconds = 302,
                         .data.cname = {.target = "target.example.org."}}
    },
    [RECORD_PTR] = {
        "record_ptr", {.type = DNSP_TYPE_PTR, .ttl_seconds = 303,
                       .data.ptr = {.target = "host.example.org."}}
    },
    [RECORD_MX] = {
        "record_mx", {.type = DNSP_TYPE_MX, .ttl_seconds = 654,
                      .data.mx = {.preference = 23, .exchange = "mail.example.org."}}
    },
    [RECORD_SRV] = {
        "record_srv", {.type = DNSP_TYPE_SRV, .ttl_seconds = 0,
                       .data.srv = {.priority = 10, .weight = 20, .port = 389,
                                    .target = "dc.example.org."}}
    },
    [RECORD_TXT] = {
        "record_txt", {.type = DNSP_TYPE_TXT, .ttl_seconds = 600,
                       .data.txt = {.count = 3, .strings = txt_parts}}
    },
    [RECORD_NS] = {
        "record_ns", {.type = DNSP_TYPE_NS, .ttl_seconds = 3600,
                      .data.ns = {.target = "ns1.example.org."}}
    },
    [RECORD_SOA] = {
        "record_soa", {.type = DNSP_TYPE_SOA, .ttl_seconds = 7200,
                       .data.soa = {.primary_server = "ns1.example.org.",
                                    .administrator = "hostmaster.example.org.",
                                    .serial = 2026121001,
                                    .refresh_seconds = 900,
                                    .retry_seconds = 600,
                                    .expire_seconds = 86400,
                                    .minimum_ttl_seconds = 300}}
    },
    [RECORD_TXT_LONG] = {
        "record_txt_long", {.type = DNSP_TYPE_TXT, .ttl_seconds = 601,
                            .data.txt = {.count = 1, .strings = long_txt_parts}}
    }
};



struct node_case {
    const char *name;
    uint32_t children;
    size_t record_count;
    const enum record_id *records;
};

struct array_case {
    const char *name;
    size_t node_count;
    const struct node_case *nodes;

    /* A non-NULL owner also exercises the real public record-list path. */
    const char *owner;
};

static const enum record_id one_record[] = {RECORD_A};
static const enum record_id multiple_records[] = {RECORD_A, RECORD_AAAA, RECORD_TXT};
static const enum record_id service_record[] = {RECORD_SRV};

static const struct node_case empty_node[] = {{"branch", 2, 0, NULL}};
static const struct node_case single_node[] = {{"www", 0, 1, one_record}};
static const struct node_case multiple_record_node[] = {{"www", 0, 3, multiple_records}};
static const struct node_case child_nodes[] = {
    {"a", 1, 0, NULL},
    {"www", 0, 3, multiple_records},
    {"_ldap._tcp", 0, 1, service_record}
};

static const struct array_case array_cases[] = {
    {"array_empty", 0, NULL, "www"},
    {"array_empty_node", 1, empty_node, "branch"},
    {"array_single", 1, single_node, "www"},
    {"array_multiple_records", 1, multiple_record_node, "www"},
    {"array_children", 3, child_nodes, NULL}
};



static DATA_BLOB load_fixture(TALLOC_CTX *ctx)
{
    FILE *stream = fopen(fixture_path, "rb");
    long length;
    size_t size;
    uint8_t *bytes;

    if (stream == NULL) {
        fprintf(stderr, "Cannot open NDR fixture '%s': %s\n", fixture_path, strerror(errno));
        exit(EXIT_FAILURE);
    }

    CHECK(fseek(stream, 0, SEEK_END) == 0);
    length = ftell(stream);
    CHECK(length >= 0 && length <= 1024 * 1024);
    CHECK(fseek(stream, 0, SEEK_SET) == 0);

    size = (size_t)length;
    /* One spare byte also makes the intentional trailing-data test possible. */
    bytes = talloc_array(ctx, uint8_t, size + 1);
    CHECK(bytes != NULL);
    CHECK(fread(bytes, 1, size, stream) == size);
    CHECK(!ferror(stream));
    CHECK(fgetc(stream) == EOF);
    CHECK(!ferror(stream));
    CHECK(fclose(stream) == 0);
    bytes[size] = 0;

    DATA_BLOB blob = {.data = bytes, .length = size};
    return blob;
}

static enum ndr_err_code pull_record(const DATA_BLOB *blob, TALLOC_CTX *ctx,
                                     struct DNS_RPC_RECORD *record)
{
    return ndr_pull_struct_blob_all(blob, ctx, record,
        (ndr_pull_flags_fn_t)ndr_pull_DNS_RPC_RECORD);
}

static enum ndr_err_code pull_array(const DATA_BLOB *blob, TALLOC_CTX *ctx,
                                    struct DNS_RPC_RECORDS_ARRAY *array)
{
    return ndr_pull_struct_blob_all(blob, ctx, array,
        (ndr_pull_flags_fn_t)ndr_pull_DNS_RPC_RECORDS_ARRAY);
}



static void check_view(const dnsp_record_view *actual, const dnsp_record_view *expected)
{
    CHECK(actual->type == expected->type);
    CHECK(actual->ttl_seconds == expected->ttl_seconds);

    switch (expected->type) {
    case DNSP_TYPE_A:
        CHECK(strcmp(actual->data.a.address, expected->data.a.address) == 0);
        break;
    case DNSP_TYPE_AAAA:
        CHECK(strcmp(actual->data.aaaa.address, expected->data.aaaa.address) == 0);
        break;
    case DNSP_TYPE_CNAME:
        CHECK(strcmp(actual->data.cname.target, expected->data.cname.target) == 0);
        break;
    case DNSP_TYPE_PTR:
        CHECK(strcmp(actual->data.ptr.target, expected->data.ptr.target) == 0);
        break;
    case DNSP_TYPE_NS:
        CHECK(strcmp(actual->data.ns.target, expected->data.ns.target) == 0);
        break;
    case DNSP_TYPE_MX:
        CHECK(actual->data.mx.preference == expected->data.mx.preference);
        CHECK(strcmp(actual->data.mx.exchange, expected->data.mx.exchange) == 0);
        break;
    case DNSP_TYPE_SRV:
        CHECK(actual->data.srv.priority == expected->data.srv.priority);
        CHECK(actual->data.srv.weight == expected->data.srv.weight);
        CHECK(actual->data.srv.port == expected->data.srv.port);
        CHECK(strcmp(actual->data.srv.target, expected->data.srv.target) == 0);
        break;
    case DNSP_TYPE_TXT:
        CHECK(actual->data.txt.count == expected->data.txt.count);
        CHECK(actual->data.txt.strings != NULL);
        for (size_t i = 0; i < expected->data.txt.count; ++i) {
            const dnsp_txt_string *part = &actual->data.txt.strings[i];
            const dnsp_txt_string *wanted = &expected->data.txt.strings[i];
            CHECK(part->length == wanted->length);
            CHECK(part->data != NULL);
            CHECK(memcmp(part->data, wanted->data, wanted->length) == 0);
        }
        break;
    case DNSP_TYPE_SOA:
        CHECK(strcmp(actual->data.soa.primary_server, expected->data.soa.primary_server) == 0);
        CHECK(strcmp(actual->data.soa.administrator, expected->data.soa.administrator) == 0);
        CHECK(actual->data.soa.serial == expected->data.soa.serial);
        CHECK(actual->data.soa.refresh_seconds == expected->data.soa.refresh_seconds);
        CHECK(actual->data.soa.retry_seconds == expected->data.soa.retry_seconds);
        CHECK(actual->data.soa.expire_seconds == expected->data.soa.expire_seconds);
        CHECK(actual->data.soa.minimum_ttl_seconds == expected->data.soa.minimum_ttl_seconds);
        break;
    default:
        CHECK(false);
    }
}

static dnsp_record *convert_record(const struct DNS_RPC_RECORD *raw,
                                   const struct record_case *expected)
{
    dnsp_error error;
    const dnsp_record_view seed = {
        .type = DNSP_TYPE_A, .ttl_seconds = 1,
        .data.a = {.address = "198.51.100.1"}
    };

    CHECK((dnsp_record_type)raw->wType == expected->value.type);
    CHECK(raw->dwTtlSeconds == expected->value.ttl_seconds);
    CHECK(raw->dwFlags == 240);
    CHECK(raw->dwSerial == 42);
    CHECK(raw->dwTimeStamp == 0);
    CHECK(raw->dwReserved == 0);

    dnsp_record *record = dnsp_record_create(&seed, &error);
    CHECK(record != NULL && error.code == DNSP_OK);
    CHECK(dnsp_record_from_rpc(record, raw, &error));
    CHECK(error.code == DNSP_OK);
    return record;
}

static void check_record(const dnsp_record *record, const struct record_case *expected)
{
    dnsp_error error;
    dnsp_record_view view;

    dnsp_record_get(record, &view, &error);
    CHECK(error.code == DNSP_OK);
    check_view(&view, &expected->value);
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && error.code == DNSP_OK && metadata->available == 1);
    CHECK(metadata->flags == DNSP_RECORD_RANK_ZONE && metadata->timestamp == 0);
}



/* Only the transport boundary is replaced. Its response is decoded from the
 * fixture instead of constructing a ready-made C structure. Other RPC paths
 * abort: a fixture test must never connect to or change a DNS server.
 */
static DATA_BLOB enum_blob;
static const char *enum_owner;
static unsigned enum_calls;

bool dnsp_rpc_enum(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                   const char *owner, dnsp_record_type type, uint32_t flags,
                   struct DNS_RPC_RECORDS_ARRAY **out, dnsp_error *error)
{
    CHECK(client != NULL && client->mem_ctx != NULL);
    CHECK(strcmp(zone, "example.org") == 0);
    CHECK(enum_owner != NULL && strcmp(owner, enum_owner) == 0);
    CHECK(type == DNSP_TYPE_ALL && flags == DNS_RPC_VIEW_NO_CHILDREN);
    CHECK(enum_blob.data != NULL);
    CHECK(dnsp_error_begin(error));

    *out = talloc_zero(ctx, struct DNS_RPC_RECORDS_ARRAY);
    CHECK(*out != NULL);
    CHECK(pull_array(&enum_blob, *out, *out) == NDR_ERR_SUCCESS);
    ++enum_calls;
    return true;
}

static void forbidden_rpc(const char *operation)
{
    fprintf(stderr, "Unexpected RPC operation %s in fixture test: %s\n", operation, fixture_path);
    abort();
}

bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error)
{
    (void)client; (void)ctx; (void)zone; (void)operation;
    (void)type; (void)data; (void)error;
    forbidden_rpc("query");
    return false;
}

bool dnsp_rpc_complex(dnsp_client *client, TALLOC_CTX *ctx,
                      enum DNS_RPC_TYPEID input_type, union DNSSRV_RPC_UNION input,
                      enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data,
                      dnsp_error *error)
{
    (void)client; (void)ctx; (void)input_type; (void)input;
    (void)type; (void)data; (void)error;
    forbidden_rpc("complex operation");
    return false;
}

bool dnsp_rpc_operation(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                        const char *operation, enum DNS_RPC_TYPEID type,
                        union DNSSRV_RPC_UNION data, dnsp_error *error)
{
    (void)client; (void)ctx; (void)zone; (void)operation;
    (void)type; (void)data; (void)error;
    forbidden_rpc("operation");
    return false;
}

bool dnsp_rpc_update(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                     const char *owner, struct DNS_RPC_RECORD_BUF *add,
                     struct DNS_RPC_RECORD_BUF *remove, dnsp_error *error)
{
    (void)client; (void)ctx; (void)zone; (void)owner;
    (void)add; (void)remove; (void)error;
    forbidden_rpc("update");
    return false;
}



static void test_record(const struct record_case *expected)
{
    TALLOC_CTX *input = talloc_new(NULL);
    struct DNS_RPC_RECORD raw = {0};
    CHECK(input != NULL);

    DATA_BLOB blob = load_fixture(input);
    CHECK(pull_record(&blob, input, &raw) == NDR_ERR_SUCCESS);
    dnsp_record *record = convert_record(&raw, expected);

    /* The public value must not retain raw-response or input-buffer pointers. */
    talloc_free(input);
    check_record(record, expected);
    dnsp_record_free(record);
    CHECK(enum_calls == 0);
}

static void test_array(const struct array_case *expected)
{
    TALLOC_CTX *input = talloc_new(NULL);
    TALLOC_CTX *output = talloc_new(NULL);
    struct DNS_RPC_RECORDS_ARRAY raw = {0};
    dnsp_record_list *list = NULL;
    dnsp_error error;
    size_t count = 0, index = 0;
    CHECK(input != NULL && output != NULL);

    DATA_BLOB blob = load_fixture(input);
    CHECK(pull_array(&blob, input, &raw) == NDR_ERR_SUCCESS);
    CHECK(raw.count == expected->node_count);
    for (size_t i = 0; i < expected->node_count; ++i) {
        count += expected->nodes[i].record_count;
    }
    dnsp_record **records = talloc_array(output, dnsp_record *, count ? count : 1);
    CHECK(records != NULL);

    for (size_t i = 0; i < expected->node_count; ++i) {
        const struct DNS_RPC_RECORDS *node = &raw.rec[i];
        const struct node_case *wanted = &expected->nodes[i];
        size_t name_length = strlen(wanted->name);
        CHECK(node->dnsNodeName.len == name_length);
        CHECK(strcmp(node->dnsNodeName.str, wanted->name) == 0);
        CHECK(node->wLength == ((12 + 1 + name_length + 3) & ~(size_t)3));
        CHECK(node->dwFlags == 0);
        CHECK(node->dwChildCount == wanted->children);
        CHECK(node->wRecordCount == wanted->record_count);
        for (size_t j = 0; j < wanted->record_count; ++j) {
            records[index++] = convert_record(&node->records[j],
                &record_cases[wanted->records[j]]);
        }
    }
    CHECK(index == count);

    if (expected->owner != NULL) {
        dnsp_client client = {.mem_ctx = output};
        enum_blob = blob;
        enum_owner = expected->owner;
        list = dnsp_records_list(&client, "Example.ORG.", expected->owner,
                                 DNSP_TYPE_ALL, &error);
        CHECK(list != NULL && error.code == DNSP_OK);
        CHECK(enum_calls == 1);
        CHECK(dnsp_record_list_count(list) == count);
    } else {
        CHECK(enum_calls == 0);
    }

    memset(&enum_blob, 0, sizeof(enum_blob));
    enum_owner = NULL;
    talloc_free(input);

    index = 0;
    for (size_t i = 0; i < expected->node_count; ++i) {
        const struct node_case *node = &expected->nodes[i];
        for (size_t j = 0; j < node->record_count; ++j) {
            const struct record_case *wanted = &record_cases[node->records[j]];
            check_record(records[index], wanted);
            if (list != NULL) {
                const dnsp_record *entry = dnsp_record_list_get(list, index, &error);
                CHECK(entry != NULL && error.code == DNSP_OK);
                check_record(entry, wanted);
            }
            dnsp_record_free(records[index++]);
        }
    }

    dnsp_record_list_free(list);
    talloc_free(output);
}

static void test_metadata(void)
{
    TALLOC_CTX *input = talloc_new(NULL);
    CHECK(input != NULL);
    DATA_BLOB blob = load_fixture(input);
    CHECK(blob.length == 28);
    /* Derive a record with nonzero timestamp and unknown flag bits from the
     * frozen NDR32 header; do not generate bytes using libdnsp's encoder.
     */
    enum { FLAGS_OFFSET = 4, TIMESTAMP_OFFSET = 16 };
    const uint8_t flags_bytes[] = {0x82, 0, 1, 0x40};
    const uint8_t timestamp_bytes[] = {1, 2, 3, 4};
    memcpy(blob.data + FLAGS_OFFSET, flags_bytes, sizeof(flags_bytes));
    memcpy(blob.data + TIMESTAMP_OFFSET, timestamp_bytes, sizeof(timestamp_bytes));
    struct DNS_RPC_RECORD raw = {0};
    CHECK(pull_record(&blob, input, &raw) == NDR_ERR_SUCCESS);
    CHECK(raw.dwFlags == 0x40010082 && raw.dwTimeStamp == 0x04030201);

    dnsp_error error;
    dnsp_record *record = dnsp_record_create(&record_cases[RECORD_A].value, &error);
    CHECK(record && error.code == DNSP_OK);
    CHECK(dnsp_record_from_rpc(record, &raw, &error));
    talloc_free(input);
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && error.code == DNSP_OK && metadata->available == 1);
    CHECK(metadata->flags == 0x40010082 && metadata->timestamp == 0x04030201);
    dnsp_record_view view;
    dnsp_record_get(record, &view, &error);
    check_view(&view, &record_cases[RECORD_A].value);

    struct DNS_RPC_RECORD_BUF encoded;
    CHECK(dnsp_record_to_rpc(NULL, &view, &encoded, &error));
    CHECK(encoded.rec.dwFlags == 0 && encoded.rec.dwTimeStamp == 0 && encoded.rec.dwSerial == 0);
    dnsp_record_free(record);
    CHECK(enum_calls == 0);
}

static void test_unsupported(bool known_to_ndr)
{
    TALLOC_CTX *input = talloc_new(NULL);
    CHECK(input != NULL);
    DATA_BLOB blob = load_fixture(input);
    CHECK(blob.length == 43);
    enum { TYPE_OFFSET = 2 };
    const uint16_t type = known_to_ndr ? DNS_TYPE_DNAME : UINT16_C(0xfffe);
    blob.data[TYPE_OFFSET] = (uint8_t)type;
    blob.data[TYPE_OFFSET + 1] = (uint8_t)(type >> 8);
    struct DNS_RPC_RECORD raw = {0};
    dnsp_error error;

    if (known_to_ndr) {
        /* DNAME and CNAME carry the same name-shaped NDR union member. */
        CHECK(pull_record(&blob, input, &raw) == NDR_ERR_SUCCESS);
        CHECK(raw.wType == DNS_TYPE_DNAME);
        dnsp_record *record = dnsp_record_create(&record_cases[RECORD_A].value, &error);
        CHECK(record && error.code == DNSP_OK);
        CHECK(!dnsp_record_from_rpc(record, &raw, &error));
        CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);
        dnsp_record_view view;
        dnsp_record_get(record, &view, &error);
        CHECK(error.code == DNSP_OK);
        check_view(&view, &record_cases[RECORD_A].value);
        dnsp_record_free(record);
    } else {
        CHECK(pull_record(&blob, input, &raw) == NDR_ERR_BAD_SWITCH);
        NTSTATUS native = ndr_map_error2ntstatus(NDR_ERR_BAD_SWITCH);
        /* The generated RPC layer receives a status, not the original NDR error. */
        CHECK(NT_STATUS_EQUAL(native, ndr_map_error2ntstatus(NDR_ERR_LENGTH)));
        CHECK(dnsp_error_begin(&error));
        CHECK(!dnsp_rpc_status(native, WERR_OK, false, &error));
        CHECK(error.source == DNSP_ERROR_SOURCE_NTSTATUS);
        CHECK(error.native_code == NT_STATUS_V(native));
        CHECK(error.code != DNSP_ERROR_NOT_SUPPORTED);
    }

    CHECK(enum_calls == 0);
    talloc_free(input);
}

static void test_invalid(const char *name)
{
    TALLOC_CTX *input = talloc_new(NULL);
    CHECK(input != NULL);
    DATA_BLOB blob = load_fixture(input);

    if (strcmp(name, "trailing_record") == 0) {
        struct DNS_RPC_RECORD raw = {0};
        blob.data[blob.length++] = 0x5a;
        CHECK(pull_record(&blob, input, &raw) != NDR_ERR_SUCCESS);
    } else {
        bool array = strcmp(name, "truncated_array") == 0;
        CHECK(array || strcmp(name, "truncated_record") == 0);
        CHECK(blob.length == (array ? 44 : 28));

        /* Every strict prefix cuts required header or address bytes. The
         * zero-byte array is valid, so array truncations start at one byte.
         */
        for (size_t size = array ? 1 : 0; size < blob.length; ++size) {
            TALLOC_CTX *trial = talloc_new(input);
            DATA_BLOB truncated = {.data = blob.data, .length = size};
            struct DNS_RPC_RECORD raw_record = {0};
            struct DNS_RPC_RECORDS_ARRAY raw_array = {0};
            CHECK(trial != NULL);

            enum ndr_err_code status = array ? pull_array(&truncated, trial, &raw_array) :
                                               pull_record(&truncated, trial, &raw_record);
            if (status == NDR_ERR_SUCCESS) {
                fprintf(stderr, "Decoder accepted truncated %s at %zu/%zu bytes\n",
                        name, size, blob.length);
            }
            CHECK(status != NDR_ERR_SUCCESS);
            talloc_free(trial);
        }
    }

    CHECK(enum_calls == 0);
    talloc_free(input);
}



int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s CASE /absolute/path/to/fixture.bin\n", argv[0]);
        return EXIT_FAILURE;
    }

    fixture_path = argv[2];
    if (strcmp(argv[1], "record_dname_unsupported") == 0 || strcmp(argv[1], "record_unknown_type") == 0) {
        test_unsupported(strcmp(argv[1], "record_dname_unsupported") == 0);
        printf("PASS: unsupported-type boundary derived from %s\n", fixture_path);
        return EXIT_SUCCESS;
    }
    if (strcmp(argv[1], "record_metadata") == 0) {
        test_metadata();
        printf("PASS: metadata derived from %s\n", fixture_path);
        return EXIT_SUCCESS;
    }
    memset(long_txt, 'x', sizeof(long_txt) - 1);

    for (size_t i = 0; i < RECORD_COUNT; ++i) {
        if (strcmp(argv[1], record_cases[i].name) == 0) {
            test_record(&record_cases[i]);
            printf("PASS: %s from %s\n", argv[1], fixture_path);
            return EXIT_SUCCESS;
        }
    }
    for (size_t i = 0; i < sizeof(array_cases) / sizeof(array_cases[0]); ++i) {
        if (strcmp(argv[1], array_cases[i].name) == 0) {
            test_array(&array_cases[i]);
            printf("PASS: %s from %s\n", argv[1], fixture_path);
            return EXIT_SUCCESS;
        }
    }
    if (strcmp(argv[1], "truncated_record") == 0 ||
        strcmp(argv[1], "truncated_array") == 0 ||
        strcmp(argv[1], "trailing_record") == 0) {
        test_invalid(argv[1]);
        printf("PASS: %s rejected derived input from %s\n", argv[1], fixture_path);
        return EXIT_SUCCESS;
    }

    fprintf(stderr, "Unknown NDR fixture case: %s\n", argv[1]);
    return EXIT_FAILURE;
}
