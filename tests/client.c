/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <credentials.h>
#include <dcerpc.h>
#include <errno.h>
#include <krb5.h>
#include <param.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

enum credential_failure { CREDENTIALS_NORMAL, USERNAME_MISSING, DOMAIN_MISSING };
static enum credential_failure credential_failure;
static unsigned parse_calls;
static struct loadparm_context *original_loadparm;
static const char *expected_realm;
static unsigned released_configs;

enum kerberos_failure {
    KERBEROS_NORMAL, KERBEROS_INIT, KERBEROS_READ, KERBEROS_END, KERBEROS_CLOSE, KERBEROS_IMPORT
};
static enum kerberos_failure kerberos_failure;
static krb5_error_code kerberos_code;

/* No transport is reached. Only the interface pointer would be passed on. */
const struct ndr_interface_table ndr_table_dnsserver = {0};

krb5_error_code __real_krb5_init_context(krb5_context *);
krb5_error_code __wrap_krb5_init_context(krb5_context *ctx)
{
    if (kerberos_failure == KERBEROS_INIT) {
        return kerberos_code;
    }
    return __real_krb5_init_context(ctx);
}

krb5_error_code __real_krb5_cc_next_cred(krb5_context, krb5_ccache, krb5_cc_cursor *, krb5_creds *);
krb5_error_code __wrap_krb5_cc_next_cred(krb5_context ctx, krb5_ccache cache,
                                       krb5_cc_cursor *cursor, krb5_creds *ticket)
{
    if (kerberos_failure == KERBEROS_READ) {
        return kerberos_code;
    }
    return __real_krb5_cc_next_cred(ctx, cache, cursor, ticket);
}

krb5_error_code __real_krb5_cc_end_seq_get(krb5_context, krb5_ccache, krb5_cc_cursor *);
krb5_error_code __wrap_krb5_cc_end_seq_get(krb5_context ctx, krb5_ccache cache, krb5_cc_cursor *cursor)
{
    krb5_error_code code = __real_krb5_cc_end_seq_get(ctx, cache, cursor);
    return kerberos_failure == KERBEROS_END ? kerberos_code : code;
}

krb5_error_code __real_krb5_cc_close(krb5_context, krb5_ccache);
krb5_error_code __wrap_krb5_cc_close(krb5_context ctx, krb5_ccache cache)
{
    krb5_error_code code = __real_krb5_cc_close(ctx, cache);
    return kerberos_failure == KERBEROS_CLOSE ? kerberos_code : code;
}

int __real_cli_credentials_set_ccache(struct cli_credentials *, struct loadparm_context *, const char *,
                                      enum credentials_obtained, const char **);
int __wrap_cli_credentials_set_ccache(struct cli_credentials *cred, struct loadparm_context *lp,
                                      const char *name, enum credentials_obtained obtained, const char **message)
{
    if (kerberos_failure == KERBEROS_IMPORT) {
        return kerberos_code;
    }
    return __real_cli_credentials_set_ccache(cred, lp, name, obtained, message);
}

bool __real_cli_credentials_set_username(struct cli_credentials *, const char *, enum credentials_obtained);
bool __wrap_cli_credentials_set_username(struct cli_credentials *cred, const char *value,
                                          enum credentials_obtained obtained)
{
    /* Samba's setter can return true after storing NULL on allocation failure.
     * Reproduce that boundary result without failing unrelated allocations.
     */
    if (credential_failure == USERNAME_MISSING && obtained == CRED_SPECIFIED) {
        return __real_cli_credentials_set_username(cred, NULL, obtained);
    }
    return __real_cli_credentials_set_username(cred, value, obtained);
}

bool __real_cli_credentials_set_domain(struct cli_credentials *, const char *, enum credentials_obtained);
bool __wrap_cli_credentials_set_domain(struct cli_credentials *cred, const char *value,
                                        enum credentials_obtained obtained)
{
    if (credential_failure == DOMAIN_MISSING && obtained == CRED_SPECIFIED) {
        return __real_cli_credentials_set_domain(cred, NULL, obtained);
    }
    return __real_cli_credentials_set_domain(cred, value, obtained);
}

static int configuration_released(void *unused)
{
    (void)unused;
    ++released_configs;
    return 0;
}

NTSTATUS __wrap_dcerpc_parse_binding(TALLOC_CTX *ctx, const char *binding, struct dcerpc_binding **out)
{
    const dnsp_client *client = ctx;
    (void)binding;
    (void)out;
    ++parse_calls;
    CHECK(cli_credentials_get_username(client->credentials) != NULL);
    CHECK(cli_credentials_get_domain(client->credentials) != NULL);
    if (original_loadparm) {
        CHECK(loadparm_init_global(false) == original_loadparm);
        CHECK(strcmp(lpcfg_realm(original_loadparm), "BASE.EXAMPLE.INVALID") == 0);
        CHECK(strcmp(lpcfg_realm(client->loadparm), expected_realm) == 0);
        void *sentinel = talloc_new(client->loadparm);
        CHECK(sentinel != NULL);
        talloc_set_destructor(sentinel, configuration_released);
    }

    /* Stop before any socket or server access. */
    return NT_STATUS_NO_MEMORY;
}

static void ntlm_credentials(enum credential_failure failure)
{
    dnsp_client_options options = {0};
    dnsp_error error;
    options.server = "127.0.0.1";
    options.auth_type = DNSP_AUTH_NTLM;
    options.auth.ntlm.username = "local-test";
    options.auth.ntlm.password = "synthetic-not-a-domain-secret";
    credential_failure = failure;

    /* A missing/empty domain is valid. Only an absent stored pointer is OOM. */
    const char *domains[] = {NULL, "", "EXAMPLE"};
    for (size_t i = 0; i < sizeof(domains) / sizeof(domains[0]); ++i) {
        options.auth.ntlm.domain = domains[i];
        parse_calls = 0;
        CHECK(dnsp_client_open(&options, &error) == NULL);
        CHECK(error.code == DNSP_ERROR_NO_MEMORY);
        CHECK(parse_calls == (failure == CREDENTIALS_NORMAL ? 1u : 0u));
    }
}

static int configuration(const char *kind)
{
    const char *directory = getenv("TMPDIR");
    char path[4096];
    dnsp_client_options options = {0};
    dnsp_error error;
    bool missing = strcmp(kind, "config_missing") == 0;
    bool invalid = strcmp(kind, "config_invalid") == 0;
    bool unreadable = strcmp(kind, "config_unreadable") == 0;
    dnsp_status expected = invalid ? DNSP_ERROR_INVALID_ARGUMENT : DNSP_ERROR_NO_MEMORY;

    if (unreadable && geteuid() == 0) {
        puts("Permission test requires an unprivileged user");
        return 77;
    }

    CHECK(snprintf(path, sizeof(path), "%s/libdnsp-config-XXXXXX",
                   directory && *directory ? directory : "/tmp") < (int)sizeof(path));
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    FILE *stream = fdopen(fd, "w");
    CHECK(stream != NULL);
    CHECK(fputs(invalid ? "[global]\n[unterminated\n" :
                "[global]\nrealm = LOCAL.EXAMPLE.INVALID\n", stream) >= 0);
    CHECK(fclose(stream) == 0);
    if (missing) {
        CHECK(unlink(path) == 0);
    } else if (unreadable) {
        CHECK(chmod(path, 0) == 0);
        expected = DNSP_ERROR_ACCESS_DENIED;
    }
    CHECK(setenv("SMB_CONF_PATH", path, 1) == 0);

    original_loadparm = loadparm_init_global(false);
    CHECK(original_loadparm != NULL);
    CHECK(lpcfg_do_global_parameter(original_loadparm, "realm", "BASE.EXAMPLE.INVALID"));
    expected_realm = missing ? "" : "LOCAL.EXAMPLE.INVALID";
    options.server = "127.0.0.1";
    options.auth_type = DNSP_AUTH_NTLM;
    options.auth.ntlm.username = "local-test";
    options.auth.ntlm.password = "synthetic-not-a-domain-secret";

    for (unsigned i = 0; i < 20; ++i) {
        parse_calls = 0;
        CHECK(dnsp_client_open(&options, &error) == NULL);
        CHECK(error.code == expected);
        CHECK(parse_calls == (expected == DNSP_ERROR_NO_MEMORY ? 1u : 0u));
        CHECK(released_configs == (expected == DNSP_ERROR_NO_MEMORY ? i + 1 : 0u));
        CHECK(loadparm_init_global(false) == original_loadparm);
        CHECK(strcmp(getenv("SMB_CONF_PATH"), path) == 0);
    }

    if (!missing) {
        CHECK(unlink(path) == 0);
    }
    return 0;
}

static void cache_errors(void)
{
    krb5_context ctx;
    krb5_ccache cache;
    krb5_principal principal, server, saved;
    krb5_creds ticket = {0};
    krb5_timestamp now;
    char *name;
    dnsp_client_options options = {0};
    dnsp_error error;
    const enum kerberos_failure stages[] = {
        KERBEROS_INIT, KERBEROS_READ, KERBEROS_END, KERBEROS_CLOSE, KERBEROS_IMPORT
    };
    const struct { krb5_error_code native; dnsp_status expected; } cases[] = {
        {ENOMEM, DNSP_ERROR_NO_MEMORY},
        {KRB5_CC_NOMEM, DNSP_ERROR_NO_MEMORY},
        {EACCES, DNSP_ERROR_ACCESS_DENIED},
        {EPERM, DNSP_ERROR_ACCESS_DENIED},
        {KRB5_FCC_PERM, DNSP_ERROR_ACCESS_DENIED},
        {KRB5_CC_READONLY, DNSP_ERROR_ACCESS_DENIED},
        {EIO, DNSP_ERROR_UNAVAILABLE},
        {KRB5_CC_IO, DNSP_ERROR_UNAVAILABLE},
        {KRB5_FCC_INTERNAL, DNSP_ERROR_UNAVAILABLE},
        {KRB5_CONFIG_CANTOPEN, DNSP_ERROR_UNAVAILABLE},
        {KRB5_CC_UNKNOWN_TYPE, DNSP_ERROR_NOT_SUPPORTED},
        {KRB5_CC_NOSUPP, DNSP_ERROR_NOT_SUPPORTED},
        {KRB5_CONFIG_BADFORMAT, DNSP_ERROR_INVALID_ARGUMENT},
        {KRB5_CC_BADNAME, DNSP_ERROR_INVALID_ARGUMENT},
        {KRB5KRB_AP_ERR_TKT_EXPIRED, DNSP_ERROR_CREDENTIALS_EXPIRED},
        {KRB5_FCC_NOFILE, DNSP_ERROR_AUTHENTICATION},
        {KRB5_CC_FORMAT, DNSP_ERROR_AUTHENTICATION},
    };

    /* A valid-looking local ticket; no KDC, real credential or socket is used. */
    CHECK(krb5_init_context(&ctx) == 0);
    CHECK(krb5_cc_new_unique(ctx, "MEMORY", NULL, &cache) == 0);
    CHECK(krb5_cc_get_full_name(ctx, cache, &name) == 0);
    CHECK(krb5_parse_name(ctx, "test@EXAMPLE.INVALID", &principal) == 0);
    CHECK(krb5_parse_name(ctx, "krbtgt/EXAMPLE.INVALID@EXAMPLE.INVALID", &server) == 0);
    CHECK(krb5_cc_initialize(ctx, cache, principal) == 0);
    CHECK(krb5_timeofday(ctx, &now) == 0);
    ticket.client = principal;
    ticket.server = server;
    ticket.times.authtime = now - 10;
    ticket.times.endtime = now + 600;
    ticket.ticket.data = "synthetic";
    ticket.ticket.length = 9;
    CHECK(krb5_cc_store_cred(ctx, cache, &ticket) == 0);
    options.server = "127.0.0.1";
    options.auth_type = DNSP_AUTH_KERBEROS;
    options.auth.kerberos.ccache_name = name;

    for (size_t i = 0; i < sizeof(stages) / sizeof(stages[0]); ++i) {
        for (size_t j = 0; j < sizeof(cases) / sizeof(cases[0]); ++j) {
            kerberos_failure = stages[i];
            kerberos_code = cases[j].native;
            parse_calls = 0;
            CHECK(dnsp_client_open(&options, &error) == NULL);
            CHECK(error.code == cases[j].expected);
            CHECK(error.source == DNSP_ERROR_SOURCE_KRB5);
            CHECK(error.native_code == (uint32_t)cases[j].native && parse_calls == 0);
        }
    }

    kerberos_failure = KERBEROS_NORMAL;
    CHECK(krb5_cc_get_principal(ctx, cache, &saved) == 0);
    krb5_free_principal(ctx, saved);
    CHECK(krb5_cc_destroy(ctx, cache) == 0);
    krb5_free_string(ctx, name);
    krb5_free_principal(ctx, principal);
    krb5_free_principal(ctx, server);
    krb5_free_context(ctx);
}

int main(int argc, char **argv)
{
    /* Only this process is affected; never load the user's Samba config. */
    CHECK(setenv("SMB_CONF_PATH", "/dev/null", 1) == 0);

    if (argc == 2) {
        if (strcmp(argv[1], "cache_errors") == 0) {
            cache_errors();
            return 0;
        }
        if (strcmp(argv[1], "config_isolation") == 0 || strcmp(argv[1], "config_missing") == 0 ||
            strcmp(argv[1], "config_invalid") == 0 || strcmp(argv[1], "config_unreadable") == 0) {
            return configuration(argv[1]);
        }
        if (strcmp(argv[1], "ntlm_username") == 0) {
            ntlm_credentials(USERNAME_MISSING);
            return 0;
        }
        if (strcmp(argv[1], "ntlm_domain") == 0) {
            ntlm_credentials(DOMAIN_MISSING);
            return 0;
        }
        if (strcmp(argv[1], "ntlm_valid") == 0) {
            ntlm_credentials(CREDENTIALS_NORMAL);
            return 0;
        }
    }

    fprintf(stderr, "Usage: dnsp_test_client CASE (see ctest -N)\n");
    return 2;
}
