/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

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
