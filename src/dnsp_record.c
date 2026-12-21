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

const dnsp_record_metadata *dnsp_record_get_metadata(const dnsp_record *record, dnsp_error *error)
{
    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!record) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Record is NULL");
        return NULL;
    }

    return &record->metadata;
}

bool dnsp_record_metadata_equal(const dnsp_record_metadata *a, const dnsp_record_metadata *b)
{
    if (!a || !b) {
        return a == b;
    }

    return a->available == b->available &&
        (!a->available || (a->flags == b->flags && a->timestamp == b->timestamp));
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

    list->zone_name = dnsp_name_normalize(list, zone_name, error);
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
        list->items = talloc_zero_array(list, struct dnsp_record, raw->rec[0].wRecordCount);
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



static void write_record(dnsp_client *client, const char *zone_name,
                         const char *owner_name, const dnsp_record *add,
                         const dnsp_record *remove, const uint32_t *new_ttl,
                         dnsp_error *error)
{
    TALLOC_CTX *tmp;
    char *zone, *owner;
    struct DNS_RPC_RECORD_BUF add_buf, del_buf;
    dnsp_record_view add_value;

    if (!dnsp_error_begin(error)) {
        return;
    }
    if (!client || (!add && !remove)) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Client and record are required");
        return;
    }
    if ((add && !dnsp_record_writable(add, error)) || (remove && !dnsp_record_writable(remove, error))) {
        return;
    }

    tmp = talloc_new(client->mem_ctx);
    if (!tmp) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate write context");
        return;
    }

    zone = dnsp_name_normalize(tmp, zone_name, error);
    if (!zone) {
        goto done;
    }
    owner = dnsp_name_owner(tmp, zone, owner_name, error);
    if (!owner) {
        goto done;
    }

    if (add) {
        add_value = add->value;
        if (new_ttl) {
            add_value.ttl_seconds = *new_ttl;
        }
        if (!dnsp_record_to_rpc(tmp, &add_value, &add_buf, error)) {
            goto done;
        }
    }
    if (remove && !dnsp_record_to_rpc(tmp, &remove->value, &del_buf, error)) {
        goto done;
    }

    dnsp_rpc_update(client, tmp, zone, owner, add ? &add_buf : NULL, remove ? &del_buf : NULL, error);

done:
    talloc_free(tmp);
}

void dnsp_record_add(dnsp_client *client, const char *zone, const char *owner,
                     const dnsp_record *record, dnsp_error *error)
{
    write_record(client, zone, owner, record, NULL, NULL, error);
}

void dnsp_record_delete(dnsp_client *client, const char *zone, const char *owner,
                        const dnsp_record *record, dnsp_error *error)
{
    write_record(client, zone, owner, NULL, record, NULL, error);
}

void dnsp_record_update(dnsp_client *client, const char *zone, const char *owner,
                        const dnsp_record *old_record, const dnsp_record *new_record,
                        dnsp_error *error)
{
    if (!old_record || !new_record) {
        if (dnsp_error_begin(error)) {
            dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Old and new records are required");
        }
        return;
    }

    write_record(client, zone, owner, new_record, old_record, NULL, error);
}

void dnsp_record_update_ttl(dnsp_client *client, const char *zone, const char *owner,
                            const dnsp_record *record, uint32_t ttl_seconds, dnsp_error *error)
{
    write_record(client, zone, owner, record, record, &ttl_seconds, error);
}



dnsp_record_rename_result dnsp_record_rename(
    dnsp_client *client,
    const dnsp_record_rename_request *request,
    dnsp_error *error)
{
    dnsp_record_rename_result result = {0};
    dnsp_record_list *old = NULL;
    TALLOC_CTX *tmp = NULL;
    char *zone, *old_name, *new_name;
    bool found = false;

    if (!dnsp_error_begin(error)) {
        return result;
    }
    if (!client || !request) {
        goto invalid;
    }
    if (!dnsp_record_writable(request->record, error)) {
        return result;
    }

    tmp = talloc_new(client->mem_ctx);
    if (!tmp) {
        goto nomem;
    }

    zone = dnsp_name_normalize(tmp, request->zone_name, error);
    if (!zone) {
        goto done;
    }
    old_name = dnsp_name_owner(tmp, zone, request->old_owner_name, error);
    if (!old_name) {
        goto done;
    }
    new_name = dnsp_name_owner(tmp, zone, request->new_owner_name, error);
    if (!new_name) {
        goto done;
    }
    if (strcmp(old_name, new_name) == 0) {
        goto invalid;
    }

    /* Public calls below parse owner syntax. Do not feed them reduced names
     * that could themselves end in the zone; use explicit absolute forms.
     */
    old_name = dnsp_name_absolute(tmp, zone, old_name, error);
    if (!old_name) {
        goto done;
    }
    new_name = dnsp_name_absolute(tmp, zone, new_name, error);
    if (!new_name) {
        goto done;
    }

    old = dnsp_records_list(client, zone, old_name, request->record->value.type, error);
    if (!old) {
        goto done;
    }

    for (size_t i = 0; i < old->count; ++i) {
        if (dnsp_record_view_equal(&old->items[i].value, &request->record->value, false)) {
            found = true;
            break;
        }
    }
    if (!found) {
        dnsp_error_set(error, DNSP_ERROR_RECORD_NOT_FOUND, 0, 0, "The selected old record no longer exists");
        goto done;
    }

    dnsp_record_add(client, zone, new_name, request->record, error);
    dnsp_step_capture(&result.add_new, error);
    if (result.add_new.state != DNSP_STEP_SUCCEEDED) {
        goto done;
    }

    dnsp_record_delete(client, zone, old_name, request->record, error);
    dnsp_step_capture(&result.delete_old, error);
    dnsp_compound_finish(error, &result.add_new, &result.delete_old);
    goto done;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Rename requires a client, record and different owner names");
    goto done;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate rename context");

done:
    dnsp_record_list_free(old);
    talloc_free(tmp);
    return result;
}



dnsp_address_ptr_result dnsp_address_ptr_create(
    dnsp_client *client,
    const dnsp_address_ptr_request *request,
    dnsp_error *error)
{
    dnsp_address_ptr_result result = {0};
    TALLOC_CTX *tmp = NULL;
    dnsp_zone *forward = NULL, *reverse = NULL;
    dnsp_zone_list *zones = NULL;
    dnsp_record *ptr = NULL;
    dnsp_record_view ptr_view = {0};
    char *zone, *owner, *target, *reverse_name, *reverse_zone = NULL, *reverse_owner;

    if (!dnsp_error_begin(error)) {
        return result;
    }
    if (!client || !request || !request->address_record) {
        goto invalid;
    }
    if (request->address_record->value.type != DNSP_TYPE_A && request->address_record->value.type != DNSP_TYPE_AAAA) {
        goto invalid;
    }

    tmp = talloc_new(client->mem_ctx);
    if (!tmp) {
        goto nomem;
    }

    zone = dnsp_name_normalize(tmp, request->zone_name, error);
    if (!zone) {
        goto done;
    }
    owner = dnsp_name_owner(tmp, zone, request->owner_name, error);
    if (!owner) {
        goto done;
    }
    target = dnsp_name_absolute(tmp, zone, owner, error);
    if (!target) {
        goto done;
    }
    reverse_name = dnsp_reverse_name(tmp, request->address_record, error);
    if (!reverse_name) {
        goto done;
    }

    forward = dnsp_zone_query(client, zone, error);
    if (!forward) {
        goto done;
    }

    if (request->reverse_zone_name) {
        reverse_zone = dnsp_name_normalize(tmp, request->reverse_zone_name, error);
        if (!reverse_zone) {
            goto done;
        }
        if (!dnsp_name_in_zone(reverse_name, reverse_zone)) {
            goto invalid;
        }
    } else {
        zones = dnsp_zones_list(client, error);
        if (!zones) {
            goto done;
        }

        for (size_t i = 0; i < zones->count; ++i) {
            const char *candidate = zones->items[i].name;

            if (zones->items[i].is_reverse && dnsp_name_in_zone(reverse_name, candidate) &&
                (!reverse_zone || strlen(candidate) > strlen(reverse_zone))) {
                reverse_zone = (char *)candidate;
            }
        }

        if (!reverse_zone) {
            dnsp_error_set(error, DNSP_ERROR_ZONE_NOT_FOUND, 0, 0, "No existing reverse zone matches the IP address");
            goto done;
        }
    }

    reverse = dnsp_zone_query(client, reverse_zone, error);
    if (!reverse) {
        goto done;
    }
    if (!reverse->info.is_reverse) {
        goto invalid;
    }

    reverse_owner = dnsp_name_owner(tmp, reverse_zone, reverse_name, error);
    if (!reverse_owner) {
        goto done;
    }

    ptr_view.type = DNSP_TYPE_PTR;
    ptr_view.ttl_seconds = request->address_record->value.ttl_seconds;
    ptr_view.data.ptr.target = target;
    ptr = dnsp_record_create(&ptr_view, error);
    if (!ptr) {
        goto done;
    }

    dnsp_record_add(client, zone, target, request->address_record, error);
    dnsp_step_capture(&result.address, error);
    if (result.address.state != DNSP_STEP_SUCCEEDED) {
        goto done;
    }

    dnsp_record_add(client, reverse_zone, reverse_name, ptr, error);
    dnsp_step_capture(&result.ptr, error);
    dnsp_compound_finish(error, &result.address, &result.ptr);
    goto done;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid A/AAAA plus PTR request or reverse zone");
    goto done;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate PTR context");

done:
    dnsp_record_free(ptr);
    dnsp_zone_free(forward);
    dnsp_zone_free(reverse);
    dnsp_zone_list_free(zones);
    talloc_free(tmp);
    return result;
}
