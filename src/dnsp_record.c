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
