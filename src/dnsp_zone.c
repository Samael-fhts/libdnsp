/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <arpa/inet.h>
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

static dnsp_zone_transfer_policy transfer_policy(enum DNS_ZONE_SECONDARY_SECURITY policy)
{
    switch (policy) {
    case DNS_ZONE_SECSECURE_NO_SECURITY:
        return DNSP_ZONE_TRANSFER_ANY;
    case DNS_ZONE_SECSECURE_NS_ONLY:
        return DNSP_ZONE_TRANSFER_NS_ONLY;
    case DNS_ZONE_SECSECURE_LIST_ONLY:
        return DNSP_ZONE_TRANSFER_LIST_ONLY;
    case DNS_ZONE_SECSECURE_NO_XFER:
        return DNSP_ZONE_TRANSFER_DISABLED;
    default:
        return DNSP_ZONE_TRANSFER_UNKNOWN;
    }
}

static dnsp_zone_notify_policy notify_policy(enum DNS_ZONE_NOTIFY_LEVEL policy)
{
    switch (policy) {
    case DNS_ZONE_NOTIFY_OFF:
        return DNSP_ZONE_NOTIFY_DISABLED;
    case DNS_ZONE_NOTIFY_ALL_SECONDARIES:
        return DNSP_ZONE_NOTIFY_ALL_SECONDARIES;
    case DNS_ZONE_NOTIFY_LIST_ONLY:
        return DNSP_ZONE_NOTIFY_LIST_ONLY;
    default:
        return DNSP_ZONE_NOTIFY_UNKNOWN;
    }
}

static bool copy_address_list(TALLOC_CTX *ctx, const struct DNS_ADDR_ARRAY *src,
                              dnsp_address_list *dst, dnsp_error *error)
{
    char **addresses;

    if (!src || src->AddrCount == 0) {
        return true;
    }
    if (src->MaxCount != src->AddrCount || !src->AddrArray) {
        goto malformed;
    }

    addresses = talloc_zero_array(ctx, char *, src->AddrCount);
    if (!addresses) {
        goto nomem;
    }
    for (size_t i = 0; i < src->AddrCount; ++i) {
        const unsigned char *sa = (const unsigned char *)src->AddrArray[i].MaxSa;
        uint16_t family = (uint16_t)sa[0] | ((uint16_t)sa[1] << 8);
        char text[INET6_ADDRSTRLEN];
        const void *address;
        int native_family;

        /* These are Windows sockaddr families, not the host's AF_INET6 (10). */
        if (family == 2) {
            native_family = AF_INET;
            address = sa + 4;
        } else if (family == 23) {
            native_family = AF_INET6;
            address = sa + 8;
        } else {
            goto malformed;
        }
        if ((src->Family != 0 && src->Family != family) ||
            !inet_ntop(native_family, address, text, sizeof(text))) {
            goto malformed;
        }

        addresses[i] = talloc_strdup(addresses, text);
        if (!addresses[i]) {
            goto nomem;
        }
    }

    dst->addresses = (const char *const *)addresses;
    dst->count = src->AddrCount;
    return true;

malformed:
    dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid zone address list");
    return false;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy zone address list");
    return false;
}

static bool copy_properties(dnsp_zone *zone, const struct DNS_RPC_ZONE_INFO_LONGHORN *raw,
                            dnsp_error *error)
{
    dnsp_zone_properties *dst = &zone->properties;

    dst->rpc_structure_version = raw->dwRpcStructureVersion;
    dst->directory_partition_flags = raw->dwDpFlags;
    dst->aging.enabled = raw->fAging != 0;
    dst->aging.no_refresh_interval_hours = raw->dwNoRefreshInterval;
    dst->aging.refresh_interval_hours = raw->dwRefreshInterval;
    dst->aging.available_for_scavenge_time_hours = raw->dwAvailForScavengeTime;
    dst->transfer.policy = transfer_policy(raw->fSecureSecondaries);
    dst->transfer.notify_policy = notify_policy(raw->fNotifyLevel);
    dst->forwarding.timeout_seconds = raw->dwForwarderTimeout;
    dst->forwarding.is_slave = raw->fForwarderSlave != 0;
    dst->storage.is_auto_created = raw->fAutoCreated != 0;
    dst->storage.uses_wins = raw->fUseWins != 0;
    dst->storage.uses_nbstat = raw->fUseNbstat != 0;
    dst->status.last_successful_soa_check = raw->dwLastSuccessfulSoaCheck;
    dst->status.last_successful_transfer = raw->dwLastSuccessfulXfr;
    dst->status.last_transfer_attempt = raw->dwLastXfrAttempt;
    dst->status.last_transfer_result = raw->dwLastXfrResult;
    dst->status.is_queued_for_background_load = raw->fQueuedForBackgroundLoad != 0;
    dst->status.is_background_loading = raw->fBackgroundLoadInProgress != 0;

    if (raw->pszDataFile) {
        dst->storage.data_file = talloc_strdup(zone, raw->pszDataFile);
        if (!dst->storage.data_file) {
            dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy zone file name");
            return false;
        }
    }

    return copy_address_list(zone, raw->aipMasters, &dst->transfer.masters, error) &&
        copy_address_list(zone, raw->aipSecondaries, &dst->transfer.secondaries, error) &&
        copy_address_list(zone, raw->aipNotify, &dst->transfer.notify_servers, error) &&
        copy_address_list(zone, raw->aipScavengeServers, &dst->aging.scavenge_servers, error) &&
        copy_address_list(zone, raw->aipLocalMasters, &dst->transfer.local_masters, error);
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
        list->items = talloc_zero_array(list, dnsp_zone_info, raw->dwZoneCount);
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

    if (!copy_properties(zone, raw, error)) {
        goto fail;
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
            if (!zone->info.is_ds_integrated || zone->info.type == DNSP_ZONE_TYPE_CACHE ||
                zone->info.type == DNSP_ZONE_TYPE_SECONDARY_CACHE) {
                dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0,
                               "Only AD-integrated non-cache zones can be deleted");
            } else {
                dnsp_rpc_operation(client, tmp, name, "DeleteZoneFromDs", DNSSRV_TYPEID_NULL, data, error);
            }

            dnsp_zone_free(zone);
        }
    }

    talloc_free(tmp);
}
