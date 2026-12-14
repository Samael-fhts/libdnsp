/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    dnsp_error error = {0};
    dnsp_record_view input = {0}, output = {0};
    dnsp_record *record;

    if (dnsp_zone_get_properties(NULL, &error) != NULL || error.code != DNSP_ERROR_INVALID_ARGUMENT) {
        return 1;
    }

    input.type = DNSP_TYPE_MX;
    input.ttl_seconds = 300;
    input.data.mx.preference = 10;
    input.data.mx.exchange = "mail.example.org";

    record = dnsp_record_create(&input, &error);
    if (!record || error.code != DNSP_OK) {
        return 1;
    }

    dnsp_record_get(record, &output, &error);
    if (error.code != DNSP_OK || output.type != DNSP_TYPE_MX ||
        output.data.mx.preference != 10 || output.ttl_seconds != 300 ||
        strcmp(output.data.mx.exchange, "mail.example.org.") != 0) {
        dnsp_record_free(record);
        return 1;
    }

    dnsp_record_set(record, &output, &error);
    if (error.code != DNSP_OK) {
        dnsp_record_free(record);
        return 1;
    }
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    if (!metadata || error.code != DNSP_OK || metadata->available || metadata->flags || metadata->timestamp) {
        dnsp_record_free(record);
        return 1;
    }
    dnsp_record_free(record);
    if (error.code != DNSP_OK) {
        return 1;
    }

    puts("C11 consumer passed");
    return 0;
}
