/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>
#include <krb5.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

static void expect_failure(const char *name, dnsp_status expected)
{
    dnsp_error error = {0};
    dnsp_client_options options = {0};

    options.server = "127.0.0.1";
    options.auth_type = DNSP_AUTH_KERBEROS;
    options.auth.kerberos.ccache_name = name;

    dnsp_client *client = dnsp_client_open(&options, &error);
    CHECK(client == NULL);
    CHECK(error.code == expected);
    CHECK(error.source == DNSP_ERROR_SOURCE_KRB5);
    CHECK(error.native_code != 0);
}



static void check_cache(bool expired, bool future)
{
    krb5_context ctx;
    krb5_ccache cache;
    krb5_principal principal, server, saved;
    krb5_creds ticket = {0};
    krb5_timestamp now;
    char *name;

    CHECK(krb5_init_context(&ctx) == 0);
    CHECK(krb5_cc_new_unique(ctx, "MEMORY", NULL, &cache) == 0);
    CHECK(krb5_cc_get_full_name(ctx, cache, &name) == 0);
    CHECK(krb5_parse_name(ctx, "test@EXAMPLE.INVALID", &principal) == 0);
    CHECK(krb5_parse_name(ctx, "krbtgt/EXAMPLE.INVALID@EXAMPLE.INVALID", &server) == 0);
    CHECK(krb5_cc_initialize(ctx, cache, principal) == 0);

    if (expired || future) {
        CHECK(krb5_timeofday(ctx, &now) == 0);
        ticket.client = principal;
        ticket.server = server;
        ticket.times.authtime = expired ? now - 200 : now + 100;
        ticket.times.endtime = expired ? now - 100 : now + 200;
        ticket.ticket.data = "synthetic"; /* Stored only; never sent to any server. */
        ticket.ticket.length = 9;
        CHECK(krb5_cc_store_cred(ctx, cache, &ticket) == 0);
    }

    for (int i = 0; i < 10; ++i) {
        expect_failure(name, expired ? DNSP_ERROR_CREDENTIALS_EXPIRED : DNSP_ERROR_AUTHENTICATION);
    }

    CHECK(krb5_cc_get_principal(ctx, cache, &saved) == 0); /* close did not destroy it */
    krb5_free_principal(ctx, saved);
    CHECK(krb5_cc_destroy(ctx, cache) == 0); /* Only our own synthetic cache. */

    krb5_free_string(ctx, name);
    krb5_free_principal(ctx, principal);
    krb5_free_principal(ctx, server);
    krb5_free_context(ctx);

}

static void missing_cache(void)
{
    const char *directory = getenv("TMPDIR");
    char path[4096], name[4101];

    if (!directory || !*directory) {
        directory = "/tmp";
    }
    CHECK(snprintf(path, sizeof(path), "%s/libdnsp-ccache-XXXXXX", directory) < (int)sizeof(path));
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    CHECK(close(fd) == 0);
    CHECK(unlink(path) == 0);
    CHECK(snprintf(name, sizeof(name), "FILE:%s", path) < (int)sizeof(name));

    expect_failure(name, DNSP_ERROR_AUTHENTICATION);
    CHECK(access(path, F_OK) == -1);
}



int main(int argc, char **argv)
{
    if (argc == 2) {
        if (strcmp(argv[1], "missing") == 0) {
            missing_cache();
            return 0;
        }
        if (strcmp(argv[1], "empty") == 0) {
            check_cache(false, false);
            return 0;
        }
        if (strcmp(argv[1], "expired") == 0) {
            check_cache(true, false);
            return 0;
        }
        if (strcmp(argv[1], "future") == 0) {
            check_cache(false, true);
            return 0;
        }
    }

    fprintf(stderr, "Usage: dnsp_test_auth missing|empty|expired|future\n");
    return 2;
}
