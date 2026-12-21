/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <arpa/inet.h>
#include <charset.h>
#include <stdio.h>
#include <string.h>

/* Length without the optional final dot, 1 for the root, 0 for invalid names. */
static size_t normalized_length(const char *name)
{
    size_t length, label = 0;

    if (name == NULL || *name == '\0') {
        return 0;
    }

    length = strnlen(name, 255);
    if (length == 1 && name[0] == '.') {
        return 1;
    }
    if (name[length - 1] == '.') {
        --length;
    }
    if (length > 253) {
        return 0;
    }

    /* ASCII/IDNA labels may contain underscores and wildcards. */
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)name[i];

        if (ch == '.') {
            if (label == 0) {
                return 0;
            }
            label = 0;
        } else {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '*')) {
                return 0;
            }
            if (++label > 63) {
                return 0;
            }
        }
    }

    return label == 0 ? 0 : length;
}

char *dnsp_name_normalize(TALLOC_CTX *ctx, const char *name, dnsp_error *error)
{
    size_t length = normalized_length(name);
    if (!length) {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0,
                       "Invalid DNS name (use ASCII/IDNA labels, at most 63 bytes each)");
        return NULL;
    }

    char *out = talloc_strndup(ctx, name, length);
    if (!out) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy DNS name");
        return NULL;
    }

    for (size_t i = 0; i < length; ++i) {
        out[i] = (char)tolower_m((unsigned char)out[i]);
    }
    return out;
}

bool dnsp_required_name_equal(const char *a, const char *b)
{
    size_t length = normalized_length(a);
    if (!length || length != normalized_length(b)) {
        return false;
    }

    for (size_t i = 0; i < length; ++i) {
        if (a[i] != b[i] && tolower_m((unsigned char)a[i]) != tolower_m((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

bool dnsp_name_equal(const char *a, const char *b)
{
    return (!a && !b) || dnsp_required_name_equal(a, b);
}

char *dnsp_name_target(TALLOC_CTX *ctx, const char *name, dnsp_error *error)
{
    char *base = dnsp_name_normalize(ctx, name, error);
    char *out;

    if (base == NULL || strcmp(base, ".") == 0) {
        return base;
    }

    out = talloc_asprintf(ctx, "%s.", base);
    talloc_free(base);
    if (out == NULL) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy DNS target");
    }

    return out;
}

bool dnsp_name_in_zone(const char *absolute, const char *zone)
{
    size_t a = strlen(absolute), z = strlen(zone);

    if (a > 1 && absolute[a - 1] == '.') {
        --a;
    }
    if (z > 1 && zone[z - 1] == '.') {
        --z;
    }
    if (z == 1 && zone[0] == '.') {
        return true;
    }

    return a >= z && strncasecmp_m(absolute + a - z, zone, z) == 0 &&
        (a == z || absolute[a - z - 1] == '.');
}



char *dnsp_name_owner(TALLOC_CTX *ctx, const char *zone, const char *name, dnsp_error *error)
{
    char *base, *out;
    size_t n, z;

    if (name != NULL && strcmp(name, "@") == 0) {
        out = talloc_strdup(ctx, "@");
        if (!out) {
            dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy owner name");
        }
        return out;
    }

    base = dnsp_name_normalize(ctx, name, error);
    if (base == NULL) {
        return NULL;
    }
    if (strcmp(base, zone) == 0) {
        talloc_free(base);
        return dnsp_name_owner(ctx, zone, "@", error);
    }
    if (strcmp(base, ".") == 0) {
        goto outside;
    }

    n = strlen(base);
    z = strlen(zone);
    if (strcmp(zone, ".") != 0 && dnsp_name_in_zone(base, zone)) {
        base[n - z - 1] = '\0';
    } else if (name[strlen(name) - 1] == '.' && strcmp(zone, ".") != 0) {
        goto outside;
    }

    /* The final expanded name must still fit a DNS name. */
    if (strcmp(zone, ".") != 0 && strlen(base) + 1 + z > 253) {
        goto outside;
    }

    return base;

outside:
    talloc_free(base);
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Owner name is outside the zone or too long");
    return NULL;
}

char *dnsp_name_absolute(TALLOC_CTX *ctx, const char *zone, const char *owner, dnsp_error *error)
{
    char *out;

    if (strcmp(owner, "@") == 0) {
        return dnsp_name_target(ctx, zone, error);
    }

    out = strcmp(zone, ".") == 0 ? talloc_asprintf(ctx, "%s.", owner) :
                                   talloc_asprintf(ctx, "%s.%s.", owner, zone);
    if (!out) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot expand owner name");
    }

    return out;
}



char *dnsp_reverse_name(TALLOC_CTX *ctx, const dnsp_record *record, dnsp_error *error)
{
    unsigned char bytes[16];
    char buffer[80], *out;
    const char hex[] = "0123456789abcdef";
    size_t pos = 0;

    if (record->value.type == DNSP_TYPE_A &&
        inet_pton(AF_INET, record->value.data.a.address, bytes) == 1) {
        snprintf(buffer, sizeof(buffer), "%u.%u.%u.%u.in-addr.arpa", bytes[3], bytes[2], bytes[1], bytes[0]);
    } else if (record->value.type == DNSP_TYPE_AAAA &&
               inet_pton(AF_INET6, record->value.data.aaaa.address, bytes) == 1) {
        for (int i = 15; i >= 0; --i) {
            buffer[pos++] = hex[bytes[i] & 15];
            buffer[pos++] = '.';
            buffer[pos++] = hex[bytes[i] >> 4];
            buffer[pos++] = '.';
        }
        memcpy(buffer + pos, "ip6.arpa", 9);
    } else {
        dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "PTR creation requires an A or AAAA record");
        return NULL;
    }

    out = talloc_strdup(ctx, buffer);
    if (!out) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot build reverse name");
    }

    return out;
}
