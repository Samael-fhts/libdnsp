/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <string.h>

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
        list->items = talloc_zero_array(list, dnsp_node_info, list->count);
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

        dst->name = dnsp_name_owner(list, list->zone_name, name, error);
        if (!dst->name) {
            goto fail;
        }

        dst->has_children = src->dwChildCount != 0;
        dst->has_records = src->wRecordCount != 0;

        /* Samba suppresses a child's RRs when that child also has children.
         * Query that child's own RRs before declaring it an empty tree node.
         */
        if (dst->has_children) {
            dnsp_record_list *own = dnsp_records_list(client, list->zone_name, dst->name, DNSP_TYPE_ALL, error);

            if (!own) {
                goto fail;
            }

            dst->has_records = own->count != 0;
            dnsp_record_list_free(own);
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
