/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <string.h>

static bool own_record_count(dnsp_client *client, TALLOC_CTX *ctx, const char *zone,
                             const char *owner, uint32_t *count, dnsp_error *error)
{
    TALLOC_CTX *tmp = talloc_new(ctx);
    struct DNS_RPC_RECORDS_ARRAY *raw = NULL;
    bool ok = false;

    if (!tmp) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate node-count context");
        return false;
    }

    if (!dnsp_rpc_enum(client, tmp, zone, owner, DNSP_TYPE_ALL, DNS_RPC_VIEW_NO_CHILDREN, &raw, error)) {
        goto done;
    }
    if (!raw || raw->count > 1 || (raw->count && !raw->rec) ||
        (raw->count && raw->rec[0].wRecordCount && !raw->rec[0].records)) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid node-count RPC response");
        goto done;
    }

    /* NDR has decoded the array. Counting does not require public RR conversion. */
    *count = raw->count ? raw->rec[0].wRecordCount : 0;
    ok = true;

done:
    talloc_free(tmp);
    return ok;
}

dnsp_node_list *dnsp_nodes_list(dnsp_client *client, const char *zone_name,
                                const char *parent_name, dnsp_error *error)
{
    dnsp_node_list *list;
    TALLOC_CTX *tmp;
    struct DNS_RPC_RECORDS_ARRAY *raw = NULL;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!client) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Client is NULL");
        return NULL;
    }

    list = talloc_zero(NULL, dnsp_node_list);
    if (!list) {
        goto nomem;
    }

    list->mem_ctx = list;
    tmp = talloc_new(list);
    if (!tmp) {
        goto list_nomem;
    }

    list->zone_name = dnsp_name_normalize(list, zone_name, error);
    if (!list->zone_name) {
        goto fail;
    }
    list->parent_name = dnsp_name_owner(list, list->zone_name, parent_name, error);
    if (!list->parent_name) {
        goto fail;
    }

    if (!dnsp_rpc_enum(client, tmp, list->zone_name, list->parent_name,
                        DNSP_TYPE_ALL, DNS_RPC_VIEW_ONLY_CHILDREN, &raw, error)) {
        goto fail;
    }
    if (!raw || (raw->count && !raw->rec)) {
        goto malformed;
    }

    list->count = raw->count;
    if (list->count) {
        list->items = talloc_zero_array(list, dnsp_node_info, raw->count);
        if (!list->items) {
            goto list_nomem;
        }
    }

    for (size_t i = 0; i < list->count; ++i) {
        const struct DNS_RPC_RECORDS *src = &raw->rec[i];
        dnsp_node_info *dst = &list->items[i];
        const char *child = src->dnsNodeName.str;
        char *name;

        if (!child || !*child || strchr(child, '.') || strcmp(child, "@") == 0) {
            goto malformed;
        }

        name = strcmp(list->parent_name, "@") == 0 ? talloc_strdup(tmp, child) :
            talloc_asprintf(tmp, "%s.%s", child, list->parent_name);
        if (!name) {
            goto list_nomem;
        }

        /* This name is already zone-relative, not another external input. */
        name = dnsp_name_absolute(tmp, list->zone_name, name, error);
        if (!name) {
            goto fail;
        }
        dst->name = dnsp_name_owner(list, list->zone_name, name, error);
        if (!dst->name) {
            goto fail;
        }

        dst->child_count = src->dwChildCount;
        dst->record_count = src->wRecordCount;

        /* Samba suppresses a child's RRs when that child also has children.
         * Query that child's own RRs before reporting its record count.
         */
        if (dst->child_count != 0) {
            if (!own_record_count(client, tmp, list->zone_name, dst->name, &dst->record_count, error)) {
                goto fail;
            }
        }
    }

    talloc_free(tmp);
    return list;

malformed:
    dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid child-node RPC response");
    goto fail;

list_nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate child-node data");

fail:
    talloc_free(list);
    return NULL;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate node list");
    return NULL;
}
