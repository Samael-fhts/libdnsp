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
