/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <credentials.h>
#include <errno.h>
#include <inttypes.h>
#include <krb5.h>
#include <param.h>
#include <pthread.h>
#include <samba/composite.h>
#include <string.h>
#include <sys/stat.h>
#include <tevent.h>

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static NTSTATUS init_status;

/* Exported by the supported Samba SDKs, but not declared by every param.h.
 * Configuration verifies the symbol before building this implementation.
 */
extern bool lpcfg_load_no_global(struct loadparm_context *, const char *);

static void initialize_rpc(void)
{
    init_status = dcerpc_init();
}

static bool load_configuration(struct loadparm_context *ctx, dnsp_error *error)
{
    const char *path = lp_default_path();
    struct stat status;

    if (!path || !*path) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Empty Samba configuration path");
        return false;
    }
    if (stat(path, &status) != 0) {
        int code = errno;
        if (code == ENOENT) {
            /* Load an empty configuration without publishing a global context.
             * This preserves Samba's optional-default-file behavior.
             */
            path = "/dev/null";
        } else {
            dnsp_status category = code == ENOMEM ? DNSP_ERROR_NO_MEMORY :
                (code == EACCES || code == EPERM) ? DNSP_ERROR_ACCESS_DENIED : DNSP_ERROR_UNAVAILABLE;
            dnsp_error_set(error, category, 0, 0, "Cannot inspect Samba configuration (errno %d)", code);
            return false;
        }
    }

    errno = 0;
    if (!lpcfg_load_no_global(ctx, path)) {
        int code = errno;
        dnsp_status category = code == ENOMEM ? DNSP_ERROR_NO_MEMORY :
            (code == EACCES || code == EPERM) ? DNSP_ERROR_ACCESS_DENIED : DNSP_ERROR_INVALID_ARGUMENT;
        dnsp_error_set(error, category, 0, 0, "Cannot load Samba configuration (errno %d)", code);
        return false;
    }

    return true;
}

static bool kerberos_status(krb5_error_code code, const char *operation, dnsp_error *error)
{
    dnsp_status category = DNSP_ERROR_AUTHENTICATION;

    if (code == 0) {
        return true;
    }
    if (code == ENOMEM || code == KRB5_CC_NOMEM) {
        category = DNSP_ERROR_NO_MEMORY;
    } else if (code == EACCES || code == EPERM || code == KRB5_FCC_PERM || code == KRB5_CC_READONLY) {
        category = DNSP_ERROR_ACCESS_DENIED;
    } else if (code == KRB5KRB_AP_ERR_TKT_EXPIRED) {
        category = DNSP_ERROR_CREDENTIALS_EXPIRED;
    } else if (code == KRB5_CC_UNKNOWN_TYPE || code == KRB5_CC_NOSUPP) {
        category = DNSP_ERROR_NOT_SUPPORTED;
    } else if (code == KRB5_CONFIG_BADFORMAT || code == KRB5_CC_BADNAME) {
        category = DNSP_ERROR_INVALID_ARGUMENT;
    } else if (code == EIO || code == KRB5_CC_IO || code == KRB5_CONFIG_CANTOPEN || code == KRB5_FCC_INTERNAL) {
        category = DNSP_ERROR_UNAVAILABLE;
    }

    dnsp_error_set(error, category, DNSP_ERROR_SOURCE_KRB5, (uint32_t)code,
                   "%s (Kerberos code %" PRId32 ")", operation, (int32_t)code);
    return false;
}

static bool validate_ccache(const char *name, dnsp_error *error)
{
    krb5_context ctx = NULL;
    krb5_ccache cache = NULL;
    krb5_principal principal = NULL;
    krb5_cc_cursor cursor;
    krb5_creds ticket;
    krb5_timestamp now;
    krb5_error_code code;
    const char *operation = "Cannot initialize Kerberos context";
    bool valid = false, expired = false;

    /* Resolving a name alone does not validate a cache. In particular Samba
     * accepts a nonexistent cache and may then consider the client anonymous.
     * Inspect it read-only; never use the process default or destroy the cache.
     */
    code = krb5_init_context(&ctx);
    if (code) {
        goto done;
    }

    operation = "Cannot resolve the selected Kerberos cache";
    code = krb5_cc_resolve(ctx, name, &cache);
    if (code) {
        goto done;
    }

    operation = "Cannot read the selected Kerberos cache principal";
    code = krb5_cc_get_principal(ctx, cache, &principal);
    if (code) {
        goto done;
    }

    operation = "Cannot read Kerberos time";
    code = krb5_timeofday(ctx, &now);
    if (code) {
        goto done;
    }

    operation = "Cannot start reading the selected Kerberos cache";
    code = krb5_cc_start_seq_get(ctx, cache, &cursor);
    if (code) {
        goto done;
    }

    operation = "Cannot read credentials from the selected Kerberos cache";
    while ((code = krb5_cc_next_cred(ctx, cache, &cursor, &ticket)) == 0) {
        if (krb5_principal_compare(ctx, ticket.client, principal) &&
            !krb5_is_config_principal(ctx, ticket.server)) {
            krb5_timestamp start = ticket.times.starttime ? ticket.times.starttime : ticket.times.authtime;

            if (ticket.times.endtime <= now) {
                expired = true;
            } else if (start <= now && !(ticket.ticket_flags & TKT_FLG_INVALID)) {
                valid = true;
            }
        }

        krb5_free_cred_contents(ctx, &ticket);
    }

    krb5_error_code end_code = krb5_cc_end_seq_get(ctx, cache, &cursor);
    if (code == KRB5_CC_END) {
        if (end_code) {
            operation = "Cannot finish reading the selected Kerberos cache";
            code = end_code;
        } else {
            operation = "Selected Kerberos cache has no usable credentials";
            code = valid ? 0 : expired ? KRB5KRB_AP_ERR_TKT_EXPIRED : KRB5_CC_NOTFOUND;
        }
    }

done:
    if (principal) {
        krb5_free_principal(ctx, principal);
    }
    if (cache) {
        krb5_error_code close_code = krb5_cc_close(ctx, cache);
        if (code == 0 && close_code) {
            operation = "Cannot close the selected Kerberos cache";
            code = close_code;
        }
    }
    if (ctx) {
        krb5_free_context(ctx);
    }

    return kerberos_status(code, operation, error);
}

static void connect_deadline(struct tevent_context *ev, struct tevent_timer *timer,
                             struct timeval now, void *private_data)
{
    (void)ev;
    (void)timer;
    (void)now;

    /* Never free a connect request in this callback: GSS may be running a
     * nested event loop. Cancellation happens after loop_once has unwound.
     */
    *(bool *)private_data = true;
}



dnsp_client *dnsp_client_open(const dnsp_client_options *options, dnsp_error *error)
{
    dnsp_client *client = NULL;
    struct dcerpc_binding *binding = NULL;
    struct composite_context *connect;
    struct tevent_timer *timer;
    NTSTATUS status;
    char *binding_string;
    bool expired = false, loop_failed = false;
    const char *cache_error = NULL;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!options || !options->server || !*options->server ||
        (options->auth_type != DNSP_AUTH_KERBEROS && options->auth_type != DNSP_AUTH_NTLM)) {
        goto invalid;
    }
    if (strpbrk(options->server, "[],\\/ \t\r\n")) {
        goto invalid;
    }
    if (options->auth_type == DNSP_AUTH_KERBEROS &&
        (!options->auth.kerberos.ccache_name || !*options->auth.kerberos.ccache_name)) {
        goto invalid;
    }
    if (options->auth_type == DNSP_AUTH_NTLM &&
        (!options->auth.ntlm.username || !*options->auth.ntlm.username || !options->auth.ntlm.password)) {
        goto invalid;
    }
    if (options->auth_type == DNSP_AUTH_KERBEROS &&
        !validate_ccache(options->auth.kerberos.ccache_name, error)) {
        return NULL;
    }

    pthread_once(&init_once, initialize_rpc);
    if (!dnsp_rpc_status(init_status, WERR_OK, false, error)) {
        return NULL;
    }

    client = talloc_zero(NULL, dnsp_client);
    if (!client) {
        goto nomem;
    }

    client->mem_ctx = client;
    client->connect_timeout_ms = options->connect_timeout_ms ? options->connect_timeout_ms : 30000;
    client->request_timeout_ms = options->request_timeout_ms ? options->request_timeout_ms : 30000;
    client->auth_type = options->auth_type;
    client->server = talloc_strdup(client, options->server);
    client->event_ctx = tevent_context_init(client);
    client->loadparm = loadparm_init(client);
    client->credentials = cli_credentials_init(client);
    if (!client->server || !client->event_ctx || !client->loadparm || !client->credentials) {
        goto nomem;
    }

    if (!load_configuration(client->loadparm, error)) {
        goto fail;
    }
    if (!cli_credentials_set_conf(client->credentials, client->loadparm)) {
        goto nomem;
    }

    if (options->auth_type == DNSP_AUTH_KERBEROS) {
        int code = cli_credentials_set_ccache(client->credentials, client->loadparm,
            options->auth.kerberos.ccache_name, CRED_SPECIFIED, &cache_error);
        if (code != 0) {
            kerberos_status(code, "Cannot import the selected Kerberos cache into Samba", error);
            goto fail;
        }
        if (!cli_credentials_set_kerberos_state(client->credentials, CRED_USE_KERBEROS_REQUIRED, CRED_SPECIFIED)) {
            goto nomem;
        }
    } else {
        if (!cli_credentials_set_kerberos_state(client->credentials, CRED_USE_KERBEROS_DISABLED, CRED_SPECIFIED) ||
            !cli_credentials_set_username(client->credentials, options->auth.ntlm.username, CRED_SPECIFIED) ||
            !cli_credentials_set_domain(client->credentials, options->auth.ntlm.domain ? options->auth.ntlm.domain : "", CRED_SPECIFIED) ||
            !cli_credentials_set_password(client->credentials, options->auth.ntlm.password, CRED_SPECIFIED)) {
            goto nomem;
        }
        /* Setter success alone does not guarantee that Samba copied strings. */
        if (!cli_credentials_get_username(client->credentials) ||
            !cli_credentials_get_domain(client->credentials) ||
            !cli_credentials_get_password(client->credentials)) {
            goto nomem;
        }
    }
    if (cli_credentials_is_anonymous(client->credentials)) {
        dnsp_error_set(error, DNSP_ERROR_AUTHENTICATION, 0, 0, "Anonymous credentials are not permitted");
        goto fail;
    }

    binding_string = talloc_asprintf(client, "ncacn_ip_tcp:%s[seal]", client->server);
    if (!binding_string) {
        goto nomem;
    }

    status = dcerpc_parse_binding(client, binding_string, &binding);
    if (!dnsp_rpc_status(status, WERR_OK, false, error)) {
        goto fail;
    }

    connect = dcerpc_pipe_connect_b_send(client, binding, &ndr_table_dnsserver,
        client->credentials, client->event_ctx, client->loadparm);
    if (!connect) {
        goto nomem;
    }

    timer = tevent_add_timer(client->event_ctx, client,
        timeval_current_ofs(client->connect_timeout_ms / 1000,
                            (client->connect_timeout_ms % 1000) * 1000),
        connect_deadline, &expired);
    if (!timer) {
        talloc_free(connect);
        goto nomem;
    }

    while (connect->state != COMPOSITE_STATE_DONE && connect->state != COMPOSITE_STATE_ERROR && !expired) {
        if (tevent_loop_once(client->event_ctx) != 0) {
            loop_failed = true;
            break;
        }
    }

    /* Expired timers are talloc-freed by tevent; do not free timer twice. */
    if (!expired) {
        talloc_free(timer);
    }

    if (expired || loop_failed) {
        talloc_free(connect);
        status = expired ? NT_STATUS_IO_TIMEOUT : NT_STATUS_UNSUCCESSFUL;
    } else {
        status = dcerpc_pipe_connect_b_recv(connect, client, &client->pipe);
    }
    if (!dnsp_rpc_status(status, WERR_OK, false, error)) {
        goto fail;
    }

    {
        enum dcerpc_AuthType auth_type;
        enum dcerpc_AuthLevel auth_level;

        dcerpc_binding_handle_auth_info(client->pipe->binding_handle, &auth_type, &auth_level);
        if (auth_type == DCERPC_AUTH_TYPE_NONE || auth_level != DCERPC_AUTH_LEVEL_PRIVACY) {
            dnsp_error_set(error, DNSP_ERROR_AUTHENTICATION, 0, 0,
                           "An authenticated and sealed RPC connection is required");
            goto fail;
        }
    }

    dcerpc_binding_handle_set_timeout(client->pipe->binding_handle,
        (uint32_t)(((uint64_t)client->request_timeout_ms + 999) / 1000));
    return client;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid connection/authentication options");
    return NULL;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate connection resources");

fail:
    dnsp_client_close(client);
    return NULL;
}

void dnsp_client_close(dnsp_client *client)
{
    if (!client) {
        return;
    }

    /* Transport teardown must happen while the event/credentials contexts live. */
    TALLOC_FREE(client->pipe);
    talloc_free(client);
}
