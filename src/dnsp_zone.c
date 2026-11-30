/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <string.h>

static dnsp_zone_type zone_type(uint32_t type)
{
    switch (type) {
    case DNS_ZONE_TYPE_PRIMARY:
        return DNSP_ZONE_TYPE_PRIMARY;
    case DNS_ZONE_TYPE_SECONDARY:
        return DNSP_ZONE_TYPE_SECONDARY;
    case DNS_ZONE_TYPE_STUB:
        return DNSP_ZONE_TYPE_STUB;
    case DNS_ZONE_TYPE_FORWARDER:
        return DNSP_ZONE_TYPE_FORWARDER;
    case DNS_ZONE_TYPE_CACHE:
        return DNSP_ZONE_TYPE_CACHE;
    case DNS_ZONE_TYPE_SECONDARY_CACHE:
        return DNSP_ZONE_TYPE_SECONDARY_CACHE;
    default:
        return DNSP_ZONE_TYPE_UNKNOWN;
    }
}

static dnsp_zone_scope zone_scope(uint32_t flags, const char *partition)
{
    if (flags & DNS_DP_DOMAIN_DEFAULT) {
        return DNSP_ZONE_SCOPE_DOMAIN;
    }
    if (flags & DNS_DP_FOREST_DEFAULT) {
        return DNSP_ZONE_SCOPE_FOREST;
    }

    return partition ? DNSP_ZONE_SCOPE_CUSTOM : DNSP_ZONE_SCOPE_UNKNOWN;
}

static dnsp_zone_update_mode update_mode(enum dns_zone_update mode)
{
    switch (mode) {
    case DNS_ZONE_UPDATE_OFF:
        return DNSP_ZONE_UPDATES_DISABLED;
    case DNS_ZONE_UPDATE_UNSECURE:
        return DNSP_ZONE_UPDATES_UNSECURE;
    case DNS_ZONE_UPDATE_SECURE:
        return DNSP_ZONE_UPDATES_SECURE;
    default:
        return DNSP_ZONE_UPDATES_UNKNOWN;
    }
}



dnsp_zone_list *dnsp_zones_list(dnsp_client *client, dnsp_error *error)
{
    dnsp_zone_list *list;
    TALLOC_CTX *tmp;
    enum DNS_RPC_TYPEID type = DNSSRV_TYPEID_NULL;
    union DNSSRV_RPC_UNION input = {0}, output = {0};
    struct DNS_RPC_ZONE_LIST_DOTNET *raw;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!client) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Client is NULL");
        return NULL;
    }

    list = talloc_zero(NULL, dnsp_zone_list);
    if (!list) {
        goto nomem;
    }

    list->mem_ctx = list;
    tmp = talloc_new(list);
    if (!tmp) {
        goto list_nomem;
    }

    input.Dword = DNS_ZONE_REQUEST_FORWARD | DNS_ZONE_REQUEST_REVERSE;
    if (!dnsp_rpc_complex(client, tmp, DNSSRV_TYPEID_DWORD, input, &type, &output, error)) {
        goto fail;
    }
    if (type != DNSSRV_TYPEID_ZONE_LIST || !output.ZoneList) {
        goto malformed;
    }

    raw = output.ZoneList;
    if (raw->dwZoneCount && !raw->ZoneArray) {
        goto malformed;
    }

    list->count = raw->dwZoneCount;
    if (list->count) {
        list->items = talloc_zero_array(list, dnsp_zone_info, list->count);
        if (!list->items) {
            goto list_nomem;
        }
    }

    for (size_t i = 0; i < list->count; ++i) {
        struct DNS_RPC_ZONE_DOTNET *src = raw->ZoneArray[i];
        dnsp_zone_info *dst = &list->items[i];

        if (!src || !src->pszZoneName) {
            goto malformed;
        }

        dst->name = dnsp_name_normalize(list, src->pszZoneName, error);
        if (!dst->name) {
            goto fail;
        }

        dst->type = zone_type(src->ZoneType);
        dst->scope = zone_scope(src->dwDpFlags, src->pszDpFqdn);
        if (src->pszDpFqdn) {
            dst->directory_partition = talloc_strdup(list, src->pszDpFqdn);
            if (!dst->directory_partition) {
                goto list_nomem;
            }
        }

        /* Samba can report fReverse in ZoneInfo without setting the matching
         * bit in EnumZones.Flags. Standard reverse-zone names are unambiguous.
         */
        dst->is_reverse = (src->Flags & DNS_RPC_ZONE_REVERSE) != 0 ||
            dnsp_name_in_zone(dst->name, "in-addr.arpa") ||
            dnsp_name_in_zone(dst->name, "ip6.arpa");
        dst->is_ds_integrated = (src->Flags & DNS_RPC_ZONE_DSINTEGRATED) != 0;
        dst->is_read_only = (src->Flags & DNS_RPC_ZONE_READONLY) != 0;
        dst->is_paused = (src->Flags & DNS_RPC_ZONE_PAUSED) != 0;
        dst->is_shutdown = (src->Flags & DNS_RPC_ZONE_SHUTDOWN) != 0;
        dst->update_mode = (src->Flags & DNS_RPC_ZONE_UPDATE_SECURE) ? DNSP_ZONE_UPDATES_SECURE :
            (src->Flags & DNS_RPC_ZONE_UPDATE_UNSECURE) ? DNSP_ZONE_UPDATES_UNSECURE : DNSP_ZONE_UPDATES_DISABLED;
    }

    talloc_free(tmp);
    return list;

malformed:
    dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid zone enumeration response");
    goto fail;

list_nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate zone-list data");

fail:
    talloc_free(list);
    return NULL;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate zone list");
    return NULL;
}



dnsp_zone *dnsp_zone_query(dnsp_client *client, const char *zone_name, dnsp_error *error)
{
    dnsp_zone *zone;
    TALLOC_CTX *tmp;
    char *name;
    enum DNS_RPC_TYPEID type = DNSSRV_TYPEID_NULL;
    union DNSSRV_RPC_UNION data = {0};
    struct DNS_RPC_ZONE_INFO_LONGHORN *raw;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!client) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Client is NULL");
        return NULL;
    }

    zone = talloc_zero(NULL, dnsp_zone);
    if (!zone) {
        goto nomem;
    }

    zone->mem_ctx = zone;
    tmp = talloc_new(zone);
    if (!tmp) {
        goto zone_nomem;
    }

    name = dnsp_name_normalize(tmp, zone_name, error);
    if (!name) {
        goto fail;
    }

    if (!dnsp_rpc_query(client, tmp, name, "ZoneInfo", &type, &data, error)) {
        if (error->code == DNSP_ERROR_NODE_NOT_FOUND) {
            error->code = DNSP_ERROR_ZONE_NOT_FOUND;
        }
        goto fail;
    }
    if (type != DNSSRV_TYPEID_ZONE_INFO || !data.ZoneInfo || !data.ZoneInfo->pszZoneName) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid zone-property response");
        goto fail;
    }

    raw = data.ZoneInfo;
    zone->info.name = dnsp_name_normalize(zone, raw->pszZoneName, error);
    if (!zone->info.name) {
        goto fail;
    }

    zone->info.type = zone_type(raw->dwZoneType);
    zone->info.scope = zone_scope(raw->dwDpFlags, raw->pszDpFqdn);
    zone->info.update_mode = update_mode(raw->fAllowUpdate);
    zone->info.is_reverse = raw->fReverse != 0;
    zone->info.is_ds_integrated = raw->fUseDatabase != 0;
    zone->info.is_read_only = raw->fReadOnlyZone != 0;
    zone->info.is_paused = raw->fPaused != 0;
    zone->info.is_shutdown = raw->fShutdown != 0;

    if (raw->pszDpFqdn) {
        zone->info.directory_partition = talloc_strdup(zone, raw->pszDpFqdn);
        if (!zone->info.directory_partition) {
            goto zone_nomem;
        }
    }
    if (raw->pwszZoneDn) {
        zone->info.directory_dn = talloc_strdup(zone, raw->pwszZoneDn);
        if (!zone->info.directory_dn) {
            goto zone_nomem;
        }
    }

    talloc_free(tmp);
    return zone;

zone_nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy zone properties");

fail:
    talloc_free(zone);
    return NULL;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate zone result");
    return NULL;
}



dnsp_zone_create_result dnsp_zone_create(
    dnsp_client *client,
    const dnsp_zone_create_options *options,
    dnsp_error *error)
{
    dnsp_zone_create_result result = {0};
    struct DNS_RPC_ZONE_CREATE_INFO_LONGHORN create = {0};
    struct DNS_RPC_NAME_AND_PARAM updates = {0};
    union DNSSRV_RPC_UNION data = {0};
    TALLOC_CTX *tmp = NULL;
    char *name;
    dnsp_zone_scope scope;
    dnsp_zone_update_mode mode;

    if (!dnsp_error_begin(error)) {
        return result;
    }
    if (!client || !options) {
        goto invalid;
    }

    scope = options->scope ? options->scope : DNSP_ZONE_SCOPE_DOMAIN;
    mode = options->update_mode ? options->update_mode : DNSP_ZONE_UPDATES_SECURE;
    if ((scope != DNSP_ZONE_SCOPE_DOMAIN && scope != DNSP_ZONE_SCOPE_FOREST) ||
        (mode != DNSP_ZONE_UPDATES_SECURE && mode != DNSP_ZONE_UPDATES_DISABLED && mode != DNSP_ZONE_UPDATES_UNSECURE)) {
        goto invalid;
    }

    tmp = talloc_new(client->mem_ctx);
    if (!tmp) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate zone-create context");
        goto done;
    }

    name = dnsp_name_normalize(tmp, options->name, error);
    if (!name) {
        goto done;
    }

    create.dwRpcStructureVersion = 2;
    create.pszZoneName = name;
    create.dwZoneType = DNS_ZONE_TYPE_PRIMARY;
    create.fAllowUpdate = mode == DNSP_ZONE_UPDATES_SECURE ? DNS_ZONE_UPDATE_SECURE :
        mode == DNSP_ZONE_UPDATES_UNSECURE ? DNS_ZONE_UPDATE_UNSECURE : DNS_ZONE_UPDATE_OFF;
    create.fDsIntegrated = 1;
    create.fLoadExisting = 1;
    create.dwDpFlags = scope == DNSP_ZONE_SCOPE_DOMAIN ? DNS_DP_DOMAIN_DEFAULT : DNS_DP_FOREST_DEFAULT;
    data.ZoneCreate = &create;

    dnsp_rpc_operation(client, tmp, NULL, "ZoneCreate", DNSSRV_TYPEID_ZONE_CREATE, data, error);
    dnsp_step_capture(&result.create, error);
    if (result.create.state != DNSP_STEP_SUCCEEDED) {
        goto done;
    }

    updates.pszNodeName = "AllowUpdate";
    updates.dwParam = create.fAllowUpdate;
    data.NameAndParam = &updates;
    dnsp_rpc_operation(client, tmp, name, "ResetDwordProperty", DNSSRV_TYPEID_NAME_AND_PARAM, data, error);
    dnsp_step_capture(&result.configure_updates, error);
    dnsp_compound_finish(error, &result.create, &result.configure_updates);
    goto done;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid client, zone scope or update mode");

done:
    talloc_free(tmp);
    return result;
}

void dnsp_zone_delete(dnsp_client *client, const char *zone_name, dnsp_error *error)
{
    TALLOC_CTX *tmp;
    dnsp_zone *zone;
    char *name;
    union DNSSRV_RPC_UNION data = {0};

    if (!dnsp_error_begin(error)) {
        return;
    }
    if (!client) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Client is NULL");
        return;
    }

    tmp = talloc_new(client->mem_ctx);
    if (!tmp) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate zone-delete context");
        return;
    }

    name = dnsp_name_normalize(tmp, zone_name, error);
    if (name) {
        zone = dnsp_zone_query(client, name, error);
        if (zone) {
            if (!zone->info.is_ds_integrated) {
                dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0,
                               "Only AD-integrated zones can be deleted");
            } else {
                dnsp_rpc_operation(client, tmp, name, "DeleteZoneFromDs", DNSSRV_TYPEID_NULL, data, error);
            }

            dnsp_zone_free(zone);
        }
    }

    talloc_free(tmp);
}
