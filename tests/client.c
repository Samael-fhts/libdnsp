/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <credentials.h>
#include <dcerpc.h>
#include <param.h>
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

enum credential_failure { CREDENTIALS_NORMAL, USERNAME_MISSING, DOMAIN_MISSING };
static enum credential_failure credential_failure;
static unsigned parse_calls;
static struct loadparm_context *original_loadparm;
static const char *expected_realm;
static unsigned released_configs;

/* No transport is reached. Only the interface pointer would be passed on. */
const struct ndr_interface_table ndr_table_dnsserver = {0};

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

static void configuration(const char *kind)
{
    const char *directory = getenv("TMPDIR");
    char path[4096];
    dnsp_client_options options = {0};
    dnsp_error error;
    bool missing = strcmp(kind, "config_missing") == 0;
    bool invalid = strcmp(kind, "config_invalid") == 0;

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
        CHECK(error.code == (invalid ? DNSP_ERROR_INVALID_ARGUMENT : DNSP_ERROR_NO_MEMORY));
        CHECK(parse_calls == (invalid ? 0u : 1u));
        CHECK(released_configs == (invalid ? 0u : i + 1));
        CHECK(loadparm_init_global(false) == original_loadparm);
        CHECK(strcmp(getenv("SMB_CONF_PATH"), path) == 0);
    }

    if (!missing) {
        CHECK(unlink(path) == 0);
    }
}

int main(int argc, char **argv)
{
    /* Only this process is affected; never load the user's Samba config. */
    CHECK(setenv("SMB_CONF_PATH", "/dev/null", 1) == 0);

    if (argc == 2) {
        if (strcmp(argv[1], "config_isolation") == 0 || strcmp(argv[1], "config_missing") == 0 ||
            strcmp(argv[1], "config_invalid") == 0) {
            configuration(argv[1]);
            return 0;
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
