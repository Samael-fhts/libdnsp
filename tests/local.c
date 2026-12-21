/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            abort(); \
        } \
    } while (0)

int main(void)
{
    dnsp_error error = {0};
    dnsp_record_view input = {0}, output = {0};
    dnsp_record *record;

    const dnsp_zone_info zone = {.name = "example.org"};
    const dnsp_zone_info summary = {.name = "Example.ORG."};
    const dnsp_zone_properties properties = {0};
    const dnsp_node_info node = {"www", 1, 0}, updated = {"WWW", 2, 0};
    CHECK(dnsp_name_equal(zone.name, summary.name));
    CHECK(dnsp_zone_info_equal(&zone, &summary));
    CHECK(dnsp_zone_properties_equal(&properties, &properties));
    CHECK(!dnsp_node_info_equal(&node, &updated));

    CHECK(dnsp_zone_get_properties(NULL, &error) == NULL);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);

    input.type = DNSP_TYPE_MX;
    input.ttl_seconds = 300;
    input.data.mx.preference = 10;
    input.data.mx.exchange = "mail.example.org";

    record = dnsp_record_create(&input, &error);
    CHECK(record && error.code == DNSP_OK);

    dnsp_record_get(record, &output, &error);
    CHECK(error.code == DNSP_OK && output.type == DNSP_TYPE_MX);
    CHECK(output.data.mx.preference == 10 && output.ttl_seconds == 300);
    CHECK(strcmp(output.data.mx.exchange, "mail.example.org.") == 0);

    CHECK(dnsp_record_view_equal(&input, &output, true));
    input.ttl_seconds = 600;
    CHECK(!dnsp_record_view_equal(&input, &output, true));
    CHECK(dnsp_record_view_equal(&input, &output, false));

    dnsp_record_set(record, &output, &error);
    CHECK(error.code == DNSP_OK);
    const dnsp_record_metadata *metadata = dnsp_record_get_metadata(record, &error);
    CHECK(metadata && error.code == DNSP_OK);
    CHECK(!metadata->available && metadata->flags == 0 && metadata->timestamp == 0);
    CHECK(dnsp_record_metadata_equal(metadata, &(dnsp_record_metadata){0}));

    dnsp_record_free(record);
    CHECK(error.code == DNSP_OK);

    puts("C11 consumer passed");
    return 0;
}
