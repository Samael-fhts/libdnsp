/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <string.h>

dnsp_record *dnsp_record_create(const dnsp_record_view *view, dnsp_error *error)
{
    dnsp_record *record;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }

    record = talloc_zero(NULL, dnsp_record);
    if (!record) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate record");
        return NULL;
    }

    record->mem_ctx = record;
    record->standalone = true;
    if (!dnsp_record_assign(record, view, error)) {
        talloc_free(record);
        return NULL;
    }

    return record;
}

void dnsp_record_set(dnsp_record *record, const dnsp_record_view *view, dnsp_error *error)
{
    if (!dnsp_error_begin(error)) {
        return;
    }
    if (!record || !record->standalone) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "A standalone mutable record is required");
        return;
    }

    dnsp_record_assign(record, view, error);
}

void dnsp_record_get(const dnsp_record *record, dnsp_record_view *out_view, dnsp_error *error)
{
    if (out_view) {
        memset(out_view, 0, sizeof(*out_view));
    }

    if (!dnsp_error_begin(error)) {
        return;
    }
    if (!record || !out_view) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Record and output view are required");
        return;
    }

    *out_view = record->value;
}

void dnsp_record_free(dnsp_record *record)
{
    if (record && record->standalone) {
        talloc_free(record);
    }
}



bool dnsp_record_writable(const dnsp_record *record, dnsp_error *error)
{
    if (!record) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Record is NULL");
        return false;
    }
    if (record->value.type == DNSP_TYPE_NS || record->value.type == DNSP_TYPE_SOA) {
        /* TODO: implement NS/SOA server editing. Keep this explicit stub
         * before conversion/RPC; never report success without changing the DC.
         */
        dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0,
                       "%s server editing is not implemented yet",
                       record->value.type == DNSP_TYPE_NS ? "NS" : "SOA");
        return false;
    }

    return true;
}



dnsp_record_list *dnsp_records_list(dnsp_client *client, const char *zone_name,
                                    const char *owner_name, dnsp_record_type type,
                                    dnsp_error *error)
{
    dnsp_record_list *list;
    TALLOC_CTX *tmp;
    struct DNS_RPC_RECORDS_ARRAY *raw = NULL;

    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!client) {
        goto invalid;
    }

    switch (type) {
    case DNSP_TYPE_ALL:
    case DNSP_TYPE_A:
    case DNSP_TYPE_AAAA:
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_MX:
    case DNSP_TYPE_PTR:
    case DNSP_TYPE_SRV:
    case DNSP_TYPE_TXT:
    case DNSP_TYPE_NS:
    case DNSP_TYPE_SOA:
        break;
    default:
        goto invalid;
    }

    list = talloc_zero(NULL, dnsp_record_list);
    if (!list) {
        goto nomem;
    }

    list->mem_ctx = list;
    tmp = talloc_new(list);
    if (!tmp) {
        goto list_nomem;
    }

    list->zone_name = dnsp_name_zone(list, zone_name, error);
    if (!list->zone_name) {
        goto fail;
    }
    list->owner_name = dnsp_name_owner(list, list->zone_name, owner_name, error);
    if (!list->owner_name) {
        goto fail;
    }

    if (!dnsp_rpc_enum(client, tmp, list->zone_name, list->owner_name, type,
                        DNS_RPC_VIEW_NO_CHILDREN, &raw, error)) {
        goto fail;
    }
    if (!raw || raw->count > 1 || (raw->count && !raw->rec)) {
        goto malformed;
    }

    list->count = raw->count ? raw->rec[0].wRecordCount : 0;
    if (list->count && !raw->rec[0].records) {
        goto malformed;
    }

    if (list->count) {
        list->items = talloc_zero_array(list, struct dnsp_record, list->count);
        if (!list->items) {
            goto list_nomem;
        }
    }

    for (size_t i = 0; i < list->count; ++i) {
        list->items[i].mem_ctx = talloc_new(list);
        if (!list->items[i].mem_ctx) {
            goto list_nomem;
        }
        if (!dnsp_record_from_rpc(&list->items[i], &raw->rec[0].records[i], error)) {
            goto fail;
        }
    }

    talloc_free(tmp);
    return list;

malformed:
    dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Invalid selected-node RPC response");
    goto fail;

list_nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate record-list data");

fail:
    talloc_free(list);
    return NULL;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid client or RR filter");
    return NULL;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate record list");
    return NULL;
}
