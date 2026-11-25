/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>
#include <krb5.h>
#include <stdio.h>
#include <stdlib.h>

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



int main(void)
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

    expect_failure(name, DNSP_ERROR_AUTHENTICATION); /* Empty, initialized cache. */

    CHECK(krb5_timeofday(ctx, &now) == 0);
    ticket.client = principal;
    ticket.server = server;
    ticket.times.authtime = now - 200;
    ticket.times.endtime = now - 100;
    ticket.ticket.data = "synthetic"; /* Stored only; never sent to any server. */
    ticket.ticket.length = 9;
    CHECK(krb5_cc_store_cred(ctx, cache, &ticket) == 0);
    expect_failure(name, DNSP_ERROR_CREDENTIALS_EXPIRED);

    CHECK(krb5_cc_get_principal(ctx, cache, &saved) == 0); /* close did not destroy it */
    krb5_free_principal(ctx, saved);
    CHECK(krb5_cc_destroy(ctx, cache) == 0); /* Only our own synthetic cache. */
    expect_failure(name, DNSP_ERROR_AUTHENTICATION); /* Now nonexistent. */

    krb5_free_string(ctx, name);
    krb5_free_principal(ctx, principal);
    krb5_free_principal(ctx, server);
    krb5_free_context(ctx);

    puts("Missing/empty/expired ccache rejection and cache ownership passed");
    return 0;
}
