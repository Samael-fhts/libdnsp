/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

static void expect_session_expired(bool write, dnsp_status expected)
{
    dnsp_error error;

    CHECK(dnsp_error_begin(&error));
    CHECK(!dnsp_rpc_status(NT_STATUS_NETWORK_SESSION_EXPIRED, WERR_OK, write, &error));
    CHECK(error.code == expected);
    CHECK(error.source == DNSP_ERROR_SOURCE_NTSTATUS);
    CHECK(error.native_code == NT_STATUS_V(NT_STATUS_NETWORK_SESSION_EXPIRED));
    CHECK(error.message[0] != '\0');
}

static void rpc_statuses(void)
{
    const struct {
        NTSTATUS native;
        dnsp_status expected;
    } cases[] = {
        {NT_STATUS_IO_TIMEOUT, DNSP_ERROR_TIMEOUT},
        {NT_STATUS_NO_MEMORY, DNSP_ERROR_NO_MEMORY},
        {NT_STATUS_ACCESS_DENIED, DNSP_ERROR_ACCESS_DENIED},
        {NT_STATUS_LOGON_FAILURE, DNSP_ERROR_AUTHENTICATION},
        {NT_STATUS_NO_LOGON_SERVERS, DNSP_ERROR_AUTHENTICATION},
        {NT_STATUS_NETWORK_SESSION_EXPIRED, DNSP_ERROR_SESSION_EXPIRED},
        {NT_STATUS_INVALID_NETWORK_RESPONSE, DNSP_ERROR_INVALID_RESPONSE},
        {NT_STATUS_RPC_PROTOCOL_ERROR, DNSP_ERROR_INVALID_RESPONSE},
        {NT_STATUS_CONNECTION_RESET, DNSP_ERROR_CONNECTION_LOST},
        {NT_STATUS_UNSUCCESSFUL, DNSP_ERROR_UNAVAILABLE},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        dnsp_error error;
        CHECK(dnsp_error_begin(&error));
        CHECK(!dnsp_rpc_status(cases[i].native, WERR_OK, false, &error));
        if (error.code != cases[i].expected) {
            fprintf(stderr, "NTSTATUS=0x%08x: expected %s, got %s\n",
                    (unsigned)NT_STATUS_V(cases[i].native), dnsp_status_name(cases[i].expected),
                    dnsp_status_name(error.code));
        }
        CHECK(error.code == cases[i].expected);
        CHECK(error.source == DNSP_ERROR_SOURCE_NTSTATUS);
        CHECK(error.native_code == NT_STATUS_V(cases[i].native));

        CHECK(!dnsp_rpc_status(cases[i].native, WERR_OK, true, &error));
        CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
        CHECK(error.native_code == NT_STATUS_V(cases[i].native));
    }
}

static void server_statuses(void)
{
    const struct {
        WERROR native;
        dnsp_status expected;
    } cases[] = {
        {WERR_ACCESS_DENIED, DNSP_ERROR_ACCESS_DENIED},
        {WERR_NOT_ENOUGH_MEMORY, DNSP_ERROR_NO_MEMORY},
        {WERR_DNS_ERROR_ZONE_DOES_NOT_EXIST, DNSP_ERROR_ZONE_NOT_FOUND},
        {WERR_DNS_ERROR_NAME_DOES_NOT_EXIST, DNSP_ERROR_NODE_NOT_FOUND},
        {WERR_DNS_ERROR_RECORD_DOES_NOT_EXIST, DNSP_ERROR_RECORD_NOT_FOUND},
        {WERR_DNS_ERROR_RECORD_ALREADY_EXISTS, DNSP_ERROR_ALREADY_EXISTS},
        {WERR_DNS_ERROR_ZONE_ALREADY_EXISTS, DNSP_ERROR_ALREADY_EXISTS},
        {WERR_CALL_NOT_IMPLEMENTED, DNSP_ERROR_NOT_SUPPORTED},
        {WERR_INVALID_PARAMETER, DNSP_ERROR_INVALID_ARGUMENT},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        dnsp_error error;
        CHECK(dnsp_error_begin(&error));
        CHECK(!dnsp_rpc_status(NT_STATUS_OK, cases[i].native, true, &error));
        if (error.code != cases[i].expected) {
            fprintf(stderr, "WERROR=0x%08x: expected %s, got %s\n",
                    (unsigned)W_ERROR_V(cases[i].native), dnsp_status_name(cases[i].expected),
                    dnsp_status_name(error.code));
        }
        CHECK(error.code == cases[i].expected);
        CHECK(error.source == DNSP_ERROR_SOURCE_WERROR);
        CHECK(error.native_code == W_ERROR_V(cases[i].native));
    }
}

static void compound_states(void)
{
    dnsp_error error;
    dnsp_step_result first = {0}, second = {0};

    CHECK(dnsp_error_begin(&error));
    dnsp_step_capture(&first, &error);
    CHECK(first.state == DNSP_STEP_SUCCEEDED);
    dnsp_error_set(&error, DNSP_ERROR_ACCESS_DENIED, DNSP_ERROR_SOURCE_WERROR,
                   W_ERROR_V(WERR_ACCESS_DENIED), "denied: %s", "second");
    dnsp_step_capture(&second, &error);
    CHECK(second.state == DNSP_STEP_FAILED);
    dnsp_compound_finish(&error, &first, &second);
    CHECK(error.code == DNSP_ERROR_PARTIAL_SUCCESS);
    CHECK(error.native_code == W_ERROR_V(WERR_ACCESS_DENIED));
    CHECK(strcmp(error.message, "denied: second") == 0);
    CHECK(first.error.code == DNSP_OK);
    CHECK(second.error.code == DNSP_ERROR_ACCESS_DENIED);

    dnsp_error_set(&error, DNSP_ERROR_OUTCOME_UNKNOWN, DNSP_ERROR_SOURCE_NTSTATUS,
                   NT_STATUS_V(NT_STATUS_IO_TIMEOUT), "uncertain");
    dnsp_step_capture(&second, &error);
    CHECK(second.state == DNSP_STEP_OUTCOME_UNKNOWN);
    dnsp_compound_finish(&error, &first, &second);
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    first = second;
    memset(&second, 0, sizeof(second));
    dnsp_compound_finish(&error, &first, &second);
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(second.state == DNSP_STEP_NOT_STARTED);
}

static void message_bounds(void)
{
    dnsp_error error;
    char text[1024];

    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = '\0';
    dnsp_error_set(&error, DNSP_ERROR_INTERNAL, DNSP_ERROR_SOURCE_NONE, 0, "%s", text);
    CHECK(strlen(error.message) == sizeof(error.message) - 1);
    CHECK(error.message[sizeof(error.message) - 1] == '\0');
    CHECK(dnsp_error_begin(&error));
    CHECK(error.code == DNSP_OK && error.source == DNSP_ERROR_SOURCE_NONE);
    CHECK(error.native_code == 0 && error.message[0] == '\0');
}

static void check_diagnostics(void)
{
    dnsp_error error;

    CHECK(dnsp_error_begin(&error));
    CHECK(!dnsp_rpc_status(NT_STATUS_ACCESS_DENIED, WERR_OK, false, &error));
    CHECK(error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(strcmp(error.message, "RPC: NT_STATUS_ACCESS_DENIED (0xC0000022)") == 0);
    CHECK(!dnsp_rpc_status(NT_STATUS_ACCESS_DENIED, WERR_OK, true, &error));
    CHECK(error.code == DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(strcmp(error.message, "RPC: NT_STATUS_ACCESS_DENIED (0xC0000022)") == 0);
    CHECK(!dnsp_rpc_status(NT_STATUS_OK, WERR_ACCESS_DENIED, true, &error));
    CHECK(error.code == DNSP_ERROR_ACCESS_DENIED);
    CHECK(strcmp(error.message, "DNS server: WERR_ACCESS_DENIED (0x00000005)") == 0);

    CHECK(!dnsp_rpc_status(NT_STATUS(0xE1234567), WERR_OK, false, &error));
    CHECK(error.code == DNSP_ERROR_UNAVAILABLE);
    CHECK(error.source == DNSP_ERROR_SOURCE_NTSTATUS && error.native_code == 0xE1234567);
    CHECK(strcmp(error.message, "RPC: NTSTATUS 0xE1234567") == 0);
    CHECK(!dnsp_rpc_status(NT_STATUS_OK, W_ERROR(0x1234), false, &error));
    CHECK(error.code == DNSP_ERROR_SERVER);
    CHECK(error.source == DNSP_ERROR_SOURCE_WERROR && error.native_code == 0x1234);
    CHECK(strcmp(error.message, "DNS server: WERROR 0x00001234") == 0);
}

static void *diagnostic_worker(void *unused)
{
    (void)unused;

    for (unsigned i = 0; i < 1000; ++i) {
        check_diagnostics();
    }

    return NULL;
}

static void diagnostic_threads(void)
{
    pthread_t workers[4];

    for (size_t i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i) {
        CHECK(pthread_create(&workers[i], NULL, diagnostic_worker, NULL) == 0);
    }
    for (size_t i = 0; i < sizeof(workers) / sizeof(workers[0]); ++i) {
        CHECK(pthread_join(workers[i], NULL) == 0);
    }
}

static void session_expiration(void)
{
    expect_session_expired(false, DNSP_ERROR_SESSION_EXPIRED);
    expect_session_expired(true, DNSP_ERROR_OUTCOME_UNKNOWN);
    CHECK(DNSP_ERROR_SESSION_EXPIRED != DNSP_ERROR_CREDENTIALS_EXPIRED);
    CHECK(strcmp(dnsp_status_name(DNSP_ERROR_SESSION_EXPIRED),
                 "DNSP_ERROR_SESSION_EXPIRED") == 0);
    CHECK(strcmp(dnsp_status_name(DNSP_ERROR_CREDENTIALS_EXPIRED),
                 "DNSP_ERROR_CREDENTIALS_EXPIRED") == 0);
}



int main(int argc, char **argv)
{
    const struct {
        const char *name;
        void (*run)(void);
    } cases[] = {
        {"session_expiration", session_expiration},
        {"rpc_statuses", rpc_statuses},
        {"server_statuses", server_statuses},
        {"compound_states", compound_states},
        {"message_bounds", message_bounds},
        {"diagnostics", check_diagnostics},
        {"diagnostic_threads", diagnostic_threads},
    };

    if (argc == 2) {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            if (strcmp(argv[1], cases[i].name) == 0) {
                cases[i].run();
                return 0;
            }
        }
    }

    fprintf(stderr, "Usage: dnsp_test_error CASE (see ctest -N)\n");
    return 2;
}
