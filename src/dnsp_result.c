/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <arpa/inet.h>
#include <string.h>

size_t dnsp_zone_list_count(const dnsp_zone_list *zones)
{
    return zones ? zones->count : 0;
}

size_t dnsp_node_list_count(const dnsp_node_list *nodes)
{
    return nodes ? nodes->count : 0;
}

size_t dnsp_record_list_count(const dnsp_record_list *records)
{
    return records ? records->count : 0;
}



void dnsp_zone_list_free(dnsp_zone_list *zones)
{
    talloc_free(zones);
}

void dnsp_node_list_free(dnsp_node_list *nodes)
{
    talloc_free(nodes);
}

void dnsp_record_list_free(dnsp_record_list *records)
{
    talloc_free(records);
}

void dnsp_zone_free(dnsp_zone *zone)
{
    talloc_free(zone);
}



dnsp_zone_info dnsp_zone_list_get(const dnsp_zone_list *zones, size_t index, dnsp_error *error)
{
    dnsp_zone_info empty = {0};

    if (!dnsp_error_begin(error)) {
        return empty;
    }
    if (!zones || index >= zones->count) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid zone-list index");
        return empty;
    }

    return zones->items[index];
}

dnsp_zone_info dnsp_zone_get_info(const dnsp_zone *zone, dnsp_error *error)
{
    dnsp_zone_info empty = {0};

    if (!dnsp_error_begin(error)) {
        return empty;
    }
    if (!zone) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Zone is NULL");
        return empty;
    }

    return zone->info;
}

static bool optional_string_equal(const char *a, const char *b)
{
    if (!a || !b) {
        return a == b;
    }

    return strcmp(a, b) == 0;
}

bool dnsp_zone_info_equal(const dnsp_zone_info *a, const dnsp_zone_info *b)
{
    if (!a || !b) {
        return a == b;
    }

    return dnsp_required_name_equal(a->name, b->name) &&
        a->type == b->type && a->scope == b->scope && a->update_mode == b->update_mode &&
        dnsp_name_equal(a->directory_partition, b->directory_partition) &&
        optional_string_equal(a->directory_dn, b->directory_dn) &&
        a->is_reverse == b->is_reverse && a->is_ds_integrated == b->is_ds_integrated &&
        a->is_read_only == b->is_read_only && a->is_paused == b->is_paused &&
        a->is_shutdown == b->is_shutdown;
}

const dnsp_zone_properties *dnsp_zone_get_properties(const dnsp_zone *zone, dnsp_error *error)
{
    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!zone) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Zone is NULL");
        return NULL;
    }

    return &zone->properties;
}

static bool address_list_equal(const dnsp_address_list *a, const dnsp_address_list *b)
{
    if (a->count != b->count || (a->count && (!a->addresses || !b->addresses))) {
        return false;
    }

    for (size_t i = 0; i < a->count; ++i) {
        const char *x = a->addresses[i], *y = b->addresses[i];

        if (!dnsp_address_equal(AF_INET, x, y) && !dnsp_address_equal(AF_INET6, x, y)) {
            return false;
        }
    }
    return true;
}

static bool aging_equal(const dnsp_zone_aging *a, const dnsp_zone_aging *b)
{
    return a->enabled == b->enabled &&
        a->no_refresh_interval_hours == b->no_refresh_interval_hours &&
        a->refresh_interval_hours == b->refresh_interval_hours &&
        a->available_for_scavenge_time_hours == b->available_for_scavenge_time_hours &&
        address_list_equal(&a->scavenge_servers, &b->scavenge_servers);
}

static bool transfer_equal(const dnsp_zone_transfer *a, const dnsp_zone_transfer *b)
{
    return a->policy == b->policy && a->notify_policy == b->notify_policy &&
        address_list_equal(&a->masters, &b->masters) &&
        address_list_equal(&a->secondaries, &b->secondaries) &&
        address_list_equal(&a->notify_servers, &b->notify_servers) &&
        address_list_equal(&a->local_masters, &b->local_masters);
}

static bool status_equal(const dnsp_zone_status *a, const dnsp_zone_status *b)
{
    return a->last_successful_soa_check == b->last_successful_soa_check &&
        a->last_successful_transfer == b->last_successful_transfer &&
        a->last_transfer_attempt == b->last_transfer_attempt &&
        a->last_transfer_result == b->last_transfer_result &&
        a->is_queued_for_background_load == b->is_queued_for_background_load &&
        a->is_background_loading == b->is_background_loading;
}

bool dnsp_zone_properties_equal(const dnsp_zone_properties *a, const dnsp_zone_properties *b)
{
    if (!a || !b) {
        return a == b;
    }

    return a->rpc_structure_version == b->rpc_structure_version &&
        a->directory_partition_flags == b->directory_partition_flags &&
        aging_equal(&a->aging, &b->aging) &&
        transfer_equal(&a->transfer, &b->transfer) &&
        a->forwarding.timeout_seconds == b->forwarding.timeout_seconds &&
        a->forwarding.is_slave == b->forwarding.is_slave &&
        optional_string_equal(a->storage.data_file, b->storage.data_file) &&
        a->storage.is_auto_created == b->storage.is_auto_created &&
        a->storage.uses_wins == b->storage.uses_wins &&
        a->storage.uses_nbstat == b->storage.uses_nbstat &&
        status_equal(&a->status, &b->status);
}



dnsp_node_info dnsp_node_list_get(const dnsp_node_list *nodes, size_t index, dnsp_error *error)
{
    dnsp_node_info empty = {0};

    if (!dnsp_error_begin(error)) {
        return empty;
    }
    if (!nodes || index >= nodes->count) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid node-list index");
        return empty;
    }

    return nodes->items[index];
}

bool dnsp_node_info_equal(const dnsp_node_info *a, const dnsp_node_info *b)
{
    if (!a || !b) {
        return a == b;
    }

    return dnsp_required_name_equal(a->name, b->name) &&
        a->record_count == b->record_count && a->child_count == b->child_count;
}



const dnsp_record *dnsp_record_list_get(const dnsp_record_list *records, size_t index, dnsp_error *error)
{
    if (!dnsp_error_begin(error)) {
        return NULL;
    }
    if (!records || index >= records->count) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid record-list index");
        return NULL;
    }

    return &records->items[index];
}
