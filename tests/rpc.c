/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <dcerpc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <tevent.h>
#include <util/tevent_ntstatus.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

/* Real tevent and the real RPC wrappers/finish run here. Only generated
 * send/recv entry points and the zone probe are replaced; no socket is opened.
 */
static bool send_failure, wait_forever, loop_failure, timer_failure;
static unsigned received, probes;
static WERROR server_result;
static const char *expected_owner;

struct reply_state {
    enum DNS_RPC_TYPEID *type;
    union DNSSRV_RPC_UNION *data;
    TALLOC_CTX *response;
};

static void complete(struct tevent_context *ev, struct tevent_timer *timer,
                     struct timeval now, void *private_data)
{
    (void)ev;
    (void)timer;
    (void)now;
    struct tevent_req *req = private_data;
    struct reply_state *state = tevent_req_data(req, struct reply_state);

    if (state->data) {
        *state->type = DNSSRV_TYPEID_ZONE_INFO;
        state->data->ZoneInfo = talloc_zero(state->response, struct DNS_RPC_ZONE_INFO_LONGHORN);
        CHECK(state->data->ZoneInfo != NULL);
        state->data->ZoneInfo->pszZoneName = talloc_strdup(state->response, "example.org");
        CHECK(state->data->ZoneInfo->pszZoneName != NULL);
    }
    tevent_req_done(req);
}

static struct tevent_req *start(TALLOC_CTX *ctx, struct tevent_context *ev,
                                enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data)
{
    struct reply_state *state;
    if (send_failure) {
        return NULL;
    }

    struct tevent_req *req = tevent_req_create(ctx, &state, struct reply_state);
    CHECK(req != NULL);
    state->type = type;
    state->data = data;
    state->response = talloc_new(state);
    CHECK(state->response != NULL);
    /* A pending completion belongs to req, so freeing req must cancel it. */
    struct tevent_timer *timer = tevent_add_timer(ev, req,
        timeval_current_ofs(wait_forever ? 1 : 0, 100), complete, req);
    CHECK(timer != NULL);
    return req;
}

static NTSTATUS receive(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    struct reply_state *state = tevent_req_data(req, struct reply_state);
    NTSTATUS status;
    ++received;
    if (tevent_req_is_nterror(req, &status)) {
        tevent_req_received(req);
        return status;
    }

    talloc_steal(ctx, state->response);
    *result = server_result;
    tevent_req_received(req);
    return NT_STATUS_OK;
}

bool __real_tevent_req_poll(struct tevent_req *req, struct tevent_context *ev);
bool __wrap_tevent_req_poll(struct tevent_req *req, struct tevent_context *ev)
{
    if (loop_failure) {
        return false;
    }
    return __real_tevent_req_poll(req, ev);
}

bool __real_tevent_req_set_endtime(struct tevent_req *req, struct tevent_context *ev,
                                  struct timeval endtime);
bool __wrap_tevent_req_set_endtime(struct tevent_req *req, struct tevent_context *ev,
                                  struct timeval endtime)
{
    if (timer_failure) {
        tevent_req_oom(req);
        return false;
    }
    return __real_tevent_req_set_endtime(req, ev, endtime);
}



struct tevent_req *dcerpc_DnssrvQuery2_send(TALLOC_CTX *ctx, struct tevent_context *ev,
    struct dcerpc_binding_handle *h, enum DNS_RPC_CLIENT_VERSION version, uint32_t flags,
    const char *server, const char *zone, const char *operation,
    enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data)
{
    (void)h;
    CHECK(version == DNS_CLIENT_VERSION_LONGHORN && flags == 0);
    CHECK(server && zone && strcmp(operation, "ZoneInfo") == 0);
    return start(ctx, ev, type, data);
}

NTSTATUS dcerpc_DnssrvQuery2_recv(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    return receive(req, ctx, result);
}

struct tevent_req *dcerpc_DnssrvUpdateRecord2_send(TALLOC_CTX *ctx, struct tevent_context *ev,
    struct dcerpc_binding_handle *h, enum DNS_RPC_CLIENT_VERSION version, uint32_t flags,
    const char *server, const char *zone, const char *owner,
    struct DNS_RPC_RECORD_BUF *add, struct DNS_RPC_RECORD_BUF *remove)
{
    (void)h;
    CHECK(version == DNS_CLIENT_VERSION_LONGHORN && flags == 0);
    CHECK(server && zone && owner && (add || remove));
    if (expected_owner) {
        CHECK(strcmp(owner, expected_owner) == 0);
    }
    return start(ctx, ev, NULL, NULL);
}

NTSTATUS dcerpc_DnssrvUpdateRecord2_recv(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    return receive(req, ctx, result);
}

/* Reject accidental use of methods outside this fixture's query/update paths. */
struct tevent_req *dcerpc_DnssrvOperation2_send(TALLOC_CTX *ctx, struct tevent_context *ev,
    struct dcerpc_binding_handle *h, enum DNS_RPC_CLIENT_VERSION version, uint32_t flags,
    const char *server, const char *zone, uint32_t context, const char *operation,
    enum DNS_RPC_TYPEID type, union DNSSRV_RPC_UNION data)
{
    (void)ctx; (void)ev; (void)h; (void)version; (void)flags; (void)server;
    (void)zone; (void)context; (void)operation; (void)type; (void)data;
    CHECK(false);
    return NULL;
}

NTSTATUS dcerpc_DnssrvOperation2_recv(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    return receive(req, ctx, result);
}

struct tevent_req *dcerpc_DnssrvComplexOperation2_send(TALLOC_CTX *ctx, struct tevent_context *ev,
    struct dcerpc_binding_handle *h, enum DNS_RPC_CLIENT_VERSION version, uint32_t flags,
    const char *server, const char *zone, const char *operation, enum DNS_RPC_TYPEID input_type,
    union DNSSRV_RPC_UNION input, enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data)
{
    (void)ctx; (void)ev; (void)h; (void)version; (void)flags; (void)server;
    (void)zone; (void)operation; (void)input_type; (void)input; (void)type; (void)data;
    CHECK(false);
    return NULL;
}

NTSTATUS dcerpc_DnssrvComplexOperation2_recv(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    return receive(req, ctx, result);
}

struct tevent_req *dcerpc_DnssrvEnumRecords2_send(TALLOC_CTX *ctx, struct tevent_context *ev,
    struct dcerpc_binding_handle *h, enum DNS_RPC_CLIENT_VERSION version, uint32_t flags,
    const char *server, const char *zone, const char *owner, const char *start_child,
    enum dns_record_type record_type, uint32_t select_flags, const char *filter_start,
    const char *filter_stop, uint32_t *length, struct DNS_RPC_RECORDS_ARRAY **out)
{
    (void)h; (void)start_child; (void)record_type; (void)filter_start; (void)filter_stop;
    CHECK(expected_owner != NULL);
    CHECK(version == DNS_CLIENT_VERSION_LONGHORN && flags == 0);
    CHECK(server && zone && strcmp(owner, expected_owner) == 0);
    CHECK(select_flags == (DNS_RPC_VIEW_AUTHORITY_DATA | DNS_RPC_VIEW_NO_CHILDREN));
    *length = 0;
    *out = talloc_zero(ctx, struct DNS_RPC_RECORDS_ARRAY);
    CHECK(*out != NULL);
    return start(ctx, ev, NULL, NULL);
}

NTSTATUS dcerpc_DnssrvEnumRecords2_recv(struct tevent_req *req, TALLOC_CTX *ctx, WERROR *result)
{
    return receive(req, ctx, result);
}

dnsp_zone *dnsp_zone_query(dnsp_client *client, const char *name, dnsp_error *error)
{
    (void)client;
    (void)name;
    ++probes;
    dnsp_error_set(error, DNSP_ERROR_ZONE_NOT_FOUND, DNSP_ERROR_SOURCE_NONE, 0, "missing zone");
    return NULL;
}

void dnsp_zone_free(dnsp_zone *zone)
{
    talloc_free(zone);
}



static void owner_names(dnsp_client *client)
{
    const struct { const char *zone; const char *relative; const char *wire; } cases[] = {
        {"example.org", "host", "host.example.org."},
        {"example.org", "host.example.org", "host.example.org.example.org."},
        {"example.org", "notexample.org", "notexample.org.example.org."},
        {"example.org", "@", "@"},
        {".", "host", "host."},
        {".", "@", "@"},
    };
    const size_t blocks = talloc_total_blocks(client);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        TALLOC_CTX *ctx = talloc_new(client);
        struct DNS_RPC_RECORDS_ARRAY *raw = NULL;
        struct DNS_RPC_RECORD_BUF add = {0};
        dnsp_error error;
        CHECK(ctx && dnsp_error_begin(&error));
        expected_owner = cases[i].wire;

        CHECK(dnsp_rpc_enum(client, ctx, cases[i].zone, cases[i].relative,
                            DNSP_TYPE_ALL, DNS_RPC_VIEW_NO_CHILDREN, &raw, &error));
        CHECK(error.code == DNSP_OK && raw != NULL);
        CHECK(dnsp_rpc_update(client, ctx, cases[i].zone, cases[i].relative, &add, NULL, &error));
        CHECK(error.code == DNSP_OK);

        talloc_free(ctx);
        CHECK(talloc_total_blocks(client) == blocks);
    }

    TALLOC_CTX *ctx = talloc_new(client);
    struct DNS_RPC_RECORDS_ARRAY *raw = NULL;
    struct DNS_RPC_RECORD_BUF add = {0};
    dnsp_error error;
    CHECK(ctx && dnsp_error_begin(&error));
    expected_owner = NULL; /* Any attempted send must fail this fixture. */
    unsigned before = received;
    CHECK(!dnsp_rpc_enum(client, ctx, "example.org", "example.org",
                         DNSP_TYPE_ALL, DNS_RPC_VIEW_NO_CHILDREN, &raw, &error));
    CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED && received == before);
    CHECK(!dnsp_rpc_update(client, ctx, "example.org", "example.org", &add, NULL, &error));
    CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED && received == before);
    talloc_free(ctx);
    CHECK(talloc_total_blocks(client) == blocks);
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: dnsp_test_rpc CASE (see ctest -N)\n");
        return 2;
    }

    bool write = false;
    bool check_owners = strcmp(argv[1], "owner_names") == 0;
    dnsp_status expected = DNSP_OK;
    server_result = WERR_OK;
    if (strcmp(argv[1], "read_timeout") == 0 || strcmp(argv[1], "write_timeout") == 0) {
        wait_forever = true;
        write = strcmp(argv[1], "write_timeout") == 0;
        expected = write ? DNSP_ERROR_OUTCOME_UNKNOWN : DNSP_ERROR_TIMEOUT;
    } else if (strcmp(argv[1], "send_failure") == 0) {
        send_failure = true;
        expected = DNSP_ERROR_NO_MEMORY;
    } else if (strcmp(argv[1], "loop_failure") == 0) {
        loop_failure = true;
        expected = DNSP_ERROR_UNAVAILABLE;
    } else if (strcmp(argv[1], "timer_failure") == 0) {
        timer_failure = true;
        expected = DNSP_ERROR_NO_MEMORY;
    } else if (strcmp(argv[1], "server_denial") == 0) {
        write = true;
        server_result = WERR_ACCESS_DENIED;
        expected = DNSP_ERROR_ACCESS_DENIED;
    } else if (strcmp(argv[1], "missing_zone") == 0) {
        write = true;
        server_result = WERR_DNS_ERROR_NAME_DOES_NOT_EXIST;
        expected = DNSP_ERROR_ZONE_NOT_FOUND;
    } else if (!check_owners && strcmp(argv[1], "success") != 0) {
        fprintf(stderr, "Unknown RPC case: %s\n", argv[1]);
        return 2;
    }

    talloc_enable_null_tracking();
    /* tevent registers process-lifetime backend descriptors on its first use.
     * Establish the baseline after registration, not before initialization.
     */
    struct tevent_context *warmup = tevent_context_init(NULL);
    CHECK(warmup != NULL);
    talloc_free(warmup);
    size_t initial_blocks = talloc_total_blocks(NULL);
    dnsp_client *client = talloc_zero(NULL, dnsp_client);
    CHECK(client != NULL);
    client->mem_ctx = client;
    client->event_ctx = tevent_context_init(client);
    client->pipe = talloc_zero(client, struct dcerpc_pipe);
    client->server = talloc_strdup(client, "test.invalid");
    client->request_timeout_ms = 2;
    CHECK(client->event_ctx && client->pipe && client->server);
    size_t baseline = talloc_total_blocks(client);

    const unsigned iterations = 20;
    if (check_owners) {
        owner_names(client);
    }
    for (unsigned i = 0; !check_owners && i < iterations; ++i) {
        TALLOC_CTX *ctx = talloc_new(client);
        CHECK(ctx != NULL);
        dnsp_error error;
        CHECK(dnsp_error_begin(&error));
        bool ok;
        if (write) {
            struct DNS_RPC_RECORD_BUF add = {0};
            ok = dnsp_rpc_update(client, ctx, "example.org", "host", &add, NULL, &error);
        } else {
            enum DNS_RPC_TYPEID type = DNSSRV_TYPEID_NULL;
            union DNSSRV_RPC_UNION data = {0};
            ok = dnsp_rpc_query(client, ctx, "example.org", "ZoneInfo", &type, &data, &error);
            if (ok) {
                CHECK(type == DNSSRV_TYPEID_ZONE_INFO);
                CHECK(strcmp(data.ZoneInfo->pszZoneName, "example.org") == 0);
            }
        }
        if (error.code != expected) {
            fprintf(stderr, "Expected %s, got %s: %s\n", dnsp_status_name(expected),
                    dnsp_status_name(error.code), error.message);
        }
        CHECK(error.code == expected);
        CHECK(ok == (expected == DNSP_OK));
        talloc_free(ctx);
        CHECK(talloc_total_blocks(client) == baseline);
    }
    if (!check_owners) {
        CHECK(received == ((send_failure || loop_failure) ? 0u : iterations));
    }
    CHECK(probes == (expected == DNSP_ERROR_ZONE_NOT_FOUND ? iterations : 0u));
    talloc_free(client);
    if (talloc_total_blocks(NULL) != initial_blocks) {
        talloc_report_full(NULL, stderr);
    }
    CHECK(talloc_total_blocks(NULL) == initial_blocks);
    talloc_disable_null_tracking();
    return 0;
}
