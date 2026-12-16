/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <string.h>
#include <tevent.h>

typedef NTSTATUS (*dnsp_rpc_recv)(struct tevent_req *, TALLOC_CTX *, WERROR *);

static bool finish(dnsp_client *client, TALLOC_CTX *ctx, struct tevent_req *req,
                   dnsp_rpc_recv recv, bool write, dnsp_error *error)
{
    NTSTATUS status;
    WERROR result = WERR_OK;
    uint32_t ms = client->request_timeout_ms;

    if (!req) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate RPC request");
        return false;
    }

    tevent_req_set_endtime(req, client->event_ctx,
                           timeval_current_ofs(ms / 1000, (ms % 1000) * 1000));
    if (!tevent_req_poll(req, client->event_ctx)) {
        status = NT_STATUS_UNSUCCESSFUL;
    } else {
        status = recv(req, ctx, &result);
    }

    talloc_free(req);
    return dnsp_rpc_status(status, result, write, error);
}



bool dnsp_rpc_query(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                    const char *operation, enum DNS_RPC_TYPEID *type,
                    union DNSSRV_RPC_UNION *data, dnsp_error *error)
{
    struct tevent_req *req = dcerpc_DnssrvQuery2_send(ctx, client->event_ctx,
        client->pipe->binding_handle, DNS_CLIENT_VERSION_LONGHORN, 0,
        client->server, zone, operation, type, data);

    return finish(client, ctx, req, dcerpc_DnssrvQuery2_recv, false, error);
}

bool dnsp_rpc_complex(dnsp_client *client, TALLOC_CTX *ctx,
                      enum DNS_RPC_TYPEID input_type, union DNSSRV_RPC_UNION input,
                      enum DNS_RPC_TYPEID *type, union DNSSRV_RPC_UNION *data,
                      dnsp_error *error)
{
    struct tevent_req *req = dcerpc_DnssrvComplexOperation2_send(ctx, client->event_ctx,
        client->pipe->binding_handle, DNS_CLIENT_VERSION_LONGHORN, 0,
        client->server, NULL, "EnumZones", input_type, input, type, data);

    return finish(client, ctx, req, dcerpc_DnssrvComplexOperation2_recv, false, error);
}



bool dnsp_rpc_operation(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                        const char *operation, enum DNS_RPC_TYPEID type,
                        union DNSSRV_RPC_UNION data, dnsp_error *error)
{
    struct tevent_req *req = dcerpc_DnssrvOperation2_send(ctx, client->event_ctx,
        client->pipe->binding_handle, DNS_CLIENT_VERSION_LONGHORN, 0,
        client->server, zone, 0, operation, type, data);

    return finish(client, ctx, req, dcerpc_DnssrvOperation2_recv, true, error);
}



static bool classify_missing_zone(dnsp_client *client, const char *zone,
                                  bool ok, dnsp_error *error)
{
    /* Samba uses NAME_DOES_NOT_EXIST for both absent owners and absent zones.
     * Only refine a definitive server error; never replay an uncertain write.
     * Keep the original diagnostic if the follow-up lookup itself fails.
     */
    if (!ok && error->code == DNSP_ERROR_NODE_NOT_FOUND) {
        dnsp_error probe_error;
        dnsp_zone *probe = dnsp_zone_query(client, zone, &probe_error);

        dnsp_zone_free(probe);
        if (probe_error.code == DNSP_ERROR_ZONE_NOT_FOUND) {
            error->code = DNSP_ERROR_ZONE_NOT_FOUND;
        }
    }

    return ok;
}

static const char *wire_owner(TALLOC_CTX *ctx, const char *zone, const char *owner, dnsp_error *error)
{
    if (strcmp(owner, "@") == 0) {
        return owner;
    }
    if (strcmp(zone, ".") != 0 && strcmp(owner, zone) == 0) {
        /* Samba's enumeration path treats this relative name as the zone apex
         * even after splitting a full wire name. Never substitute another node.
         */
        dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0,
                       "Samba DNS RPC aliases this owner with the zone apex");
        return NULL;
    }

    /* Samba also strips a zone suffix. A full name makes that step unambiguous. */
    return dnsp_name_absolute(ctx, zone, owner, error);
}

bool dnsp_rpc_enum(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                   const char *owner, dnsp_record_type type, uint32_t flags,
                   struct DNS_RPC_RECORDS_ARRAY **out, dnsp_error *error)
{
    uint32_t length = 0;
    const char *name = wire_owner(ctx, zone, owner, error);
    if (!name) {
        return false;
    }

    struct tevent_req *req = dcerpc_DnssrvEnumRecords2_send(ctx, client->event_ctx,
        client->pipe->binding_handle, DNS_CLIENT_VERSION_LONGHORN, 0,
        client->server, zone, name, NULL,
        type == DNSP_TYPE_ALL ? DNS_TYPE_ALL : (enum dns_record_type)type,
        DNS_RPC_VIEW_AUTHORITY_DATA | flags, NULL, NULL, &length, out);
    bool ok = finish(client, ctx, req, dcerpc_DnssrvEnumRecords2_recv, false, error);

    return classify_missing_zone(client, zone, ok, error);
}

bool dnsp_rpc_update(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                     const char *owner, struct DNS_RPC_RECORD_BUF *add,
                     struct DNS_RPC_RECORD_BUF *remove, dnsp_error *error)
{
    const char *name = wire_owner(ctx, zone, owner, error);
    if (!name) {
        return false;
    }

    struct tevent_req *req = dcerpc_DnssrvUpdateRecord2_send(ctx, client->event_ctx,
        client->pipe->binding_handle, DNS_CLIENT_VERSION_LONGHORN, 0,
        client->server, zone, name, add, remove);
    bool ok = finish(client, ctx, req, dcerpc_DnssrvUpdateRecord2_recv, true, error);

    return classify_missing_zone(client, zone, ok, error);
}
