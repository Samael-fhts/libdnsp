/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "dnsp_private.h"

#include <arpa/inet.h>
#include <string.h>

/* Direct casts to Samba RR types require identical DNS type numbers. */
#define CHECK_RR_TYPE(name) \
    _Static_assert((unsigned)DNSP_TYPE_##name == (unsigned)DNS_TYPE_##name, \
                   "DNS record type mismatch: " #name)

CHECK_RR_TYPE(A);
CHECK_RR_TYPE(AAAA);
CHECK_RR_TYPE(NS);
CHECK_RR_TYPE(CNAME);
CHECK_RR_TYPE(SOA);
CHECK_RR_TYPE(PTR);
CHECK_RR_TYPE(MX);
CHECK_RR_TYPE(TXT);
CHECK_RR_TYPE(SRV);

#undef CHECK_RR_TYPE

static bool valid_txt(const dnsp_txt_data *txt)
{
    if (!txt->strings || txt->count == 0 || txt->count > 255) {
        return false;
    }

    for (size_t i = 0; i < txt->count; ++i) {
        const dnsp_txt_string *part = &txt->strings[i];
        if (part->length > 255 || (part->length && (!part->data || memchr(part->data, 0, part->length)))) {
            return false;
        }
    }
    return true;
}

static bool copy_value(TALLOC_CTX *ctx, const dnsp_record_view *src,
                       dnsp_record_view *dst, dnsp_error *error)
{
    char address[INET6_ADDRSTRLEN];
    unsigned char bytes[16];
    const char *text;

    memset(dst, 0, sizeof(*dst));
    if (!src) {
        goto invalid;
    }

    dst->type = src->type;
    dst->ttl_seconds = src->ttl_seconds;

    switch (src->type) {
    case DNSP_TYPE_A:
    case DNSP_TYPE_AAAA: {
        int family = src->type == DNSP_TYPE_A ? AF_INET : AF_INET6;

        text = src->type == DNSP_TYPE_A ? src->data.a.address : src->data.aaaa.address;
        if (!text || inet_pton(family, text, bytes) != 1 || !inet_ntop(family, bytes, address, sizeof(address))) {
            goto invalid;
        }

        dst->data.a.address = talloc_strdup(ctx, address);
        if (!dst->data.a.address) {
            goto nomem;
        }
        break;
    }
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_PTR:
    case DNSP_TYPE_NS:
        dst->data.cname.target = dnsp_name_target(ctx, src->data.cname.target, error);
        if (!dst->data.cname.target) {
            return false;
        }
        break;
    case DNSP_TYPE_MX:
        dst->data.mx.preference = src->data.mx.preference;
        dst->data.mx.exchange = dnsp_name_target(ctx, src->data.mx.exchange, error);
        if (!dst->data.mx.exchange) {
            return false;
        }
        break;
    case DNSP_TYPE_SRV:
        dst->data.srv = src->data.srv;
        dst->data.srv.target = dnsp_name_target(ctx, src->data.srv.target, error);
        if (!dst->data.srv.target) {
            return false;
        }
        break;
    case DNSP_TYPE_TXT: {
        dnsp_txt_string *parts;

        if (!valid_txt(&src->data.txt)) {
            goto invalid;
        }

        /* Validation above bounds the count to the protocol's uint8_t range. */
        uint8_t count = (uint8_t)src->data.txt.count;
        parts = talloc_zero_array(ctx, dnsp_txt_string, count);
        if (!parts) {
            goto nomem;
        }

        dst->data.txt.count = src->data.txt.count;
        dst->data.txt.strings = parts;

        for (size_t i = 0; i < src->data.txt.count; ++i) {
            const dnsp_txt_string *p = &src->data.txt.strings[i];

            parts[i].length = p->length;
            parts[i].data = p->length ? talloc_strndup(ctx, p->data, p->length) : talloc_strdup(ctx, "");
            if (!parts[i].data) {
                goto nomem;
            }
        }
        break;
    }
    case DNSP_TYPE_SOA:
        dst->data.soa = src->data.soa;
        dst->data.soa.primary_server = dnsp_name_target(ctx, src->data.soa.primary_server, error);
        if (!dst->data.soa.primary_server) {
            return false;
        }
        dst->data.soa.administrator = dnsp_name_target(ctx, src->data.soa.administrator, error);
        if (!dst->data.soa.administrator) {
            return false;
        }
        break;
    default:
        dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0, "Unsupported RR type: %u", (unsigned)src->type);
        return false;
    }

    return true;

invalid:
    dnsp_error_set(error, DNSP_ERROR_INVALID_ARGUMENT, 0, 0, "Invalid resource-record data");
    return false;

nomem:
    dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot copy resource-record data");
    return false;
}

bool dnsp_record_assign(dnsp_record *record, const dnsp_record_view *view, dnsp_error *error)
{
    dnsp_record_view copied;
    TALLOC_CTX *ctx = talloc_new(record->mem_ctx);

    if (!ctx) {
        dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate record storage");
        return false;
    }
    if (!copy_value(ctx, view, &copied, error)) {
        talloc_free(ctx);
        return false;
    }

    talloc_free(record->value_ctx);
    record->value_ctx = ctx;
    record->value = copied;
    memset(&record->metadata, 0, sizeof(record->metadata));
    return true;
}



static struct DNS_RPC_NAME rpc_name(const char *text)
{
    struct DNS_RPC_NAME name = {0};

    name.str = text;
    name.len = (uint8_t)strlen(text);
    return name;
}

bool dnsp_record_to_rpc(TALLOC_CTX *ctx, const dnsp_record_view *view,
                        struct DNS_RPC_RECORD_BUF *out, dnsp_error *error)
{
    struct DNS_RPC_RECORD *r = &out->rec;

    memset(out, 0, sizeof(*out));
    r->wType = (enum dns_record_type)view->type;
    r->dwTtlSeconds = view->ttl_seconds;

    switch (view->type) {
    case DNSP_TYPE_A:
        r->data.ipv4 = view->data.a.address;
        break;
    case DNSP_TYPE_AAAA:
        r->data.ipv6 = view->data.aaaa.address;
        break;
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_NS:
        r->data.name = rpc_name(view->data.cname.target);
        break;
    case DNSP_TYPE_PTR:
        r->data.ptr = rpc_name(view->data.ptr.target);
        break;
    case DNSP_TYPE_MX:
        r->data.mx.wPreference = view->data.mx.preference;
        r->data.mx.nameExchange = rpc_name(view->data.mx.exchange);
        break;
    case DNSP_TYPE_SRV:
        r->data.srv.wPriority = view->data.srv.priority;
        r->data.srv.wWeight = view->data.srv.weight;
        r->data.srv.wPort = view->data.srv.port;
        r->data.srv.nameTarget = rpc_name(view->data.srv.target);
        break;
    case DNSP_TYPE_TXT:
        r->data.txt.count = (uint8_t)view->data.txt.count;
        r->data.txt.str = talloc_zero_array(ctx, struct DNS_RPC_NAME, r->data.txt.count);
        if (!r->data.txt.str) {
            dnsp_error_set(error, DNSP_ERROR_NO_MEMORY, 0, 0, "Cannot allocate RPC TXT strings");
            return false;
        }
        for (size_t i = 0; i < view->data.txt.count; ++i) {
            r->data.txt.str[i] = rpc_name(view->data.txt.strings[i].data);
        }
        break;
    case DNSP_TYPE_SOA:
        r->data.soa.dwSerialNo = view->data.soa.serial;
        r->data.soa.dwRefresh = view->data.soa.refresh_seconds;
        r->data.soa.dwRetry = view->data.soa.retry_seconds;
        r->data.soa.dwExpire = view->data.soa.expire_seconds;
        r->data.soa.dwMinimumTtl = view->data.soa.minimum_ttl_seconds;
        r->data.soa.NamePrimaryServer = rpc_name(view->data.soa.primary_server);
        r->data.soa.ZoneAdministratorEmail = rpc_name(view->data.soa.administrator);
        break;
    default:
        dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0, "Unsupported RPC RR type");
        return false;
    }

    return true;
}

bool dnsp_record_from_rpc(dnsp_record *record, const struct DNS_RPC_RECORD *in, dnsp_error *error)
{
    dnsp_record_view view = {0};
    dnsp_txt_string strings[255];

    view.type = (dnsp_record_type)in->wType;
    view.ttl_seconds = in->dwTtlSeconds;

    switch (in->wType) {
    case DNS_TYPE_A:
        view.data.a.address = in->data.ipv4;
        break;
    case DNS_TYPE_AAAA:
        view.data.aaaa.address = in->data.ipv6;
        break;
    case DNS_TYPE_CNAME:
    case DNS_TYPE_NS:
        view.data.cname.target = in->data.name.str;
        break;
    case DNS_TYPE_PTR:
        view.data.ptr.target = in->data.ptr.str;
        break;
    case DNS_TYPE_MX:
        view.data.mx.preference = in->data.mx.wPreference;
        view.data.mx.exchange = in->data.mx.nameExchange.str;
        break;
    case DNS_TYPE_SRV:
        view.data.srv.priority = in->data.srv.wPriority;
        view.data.srv.weight = in->data.srv.wWeight;
        view.data.srv.port = in->data.srv.wPort;
        view.data.srv.target = in->data.srv.nameTarget.str;
        break;
    case DNS_TYPE_TXT:
        if (in->data.txt.count && !in->data.txt.str) {
            goto malformed;
        }

        view.data.txt.count = in->data.txt.count;
        view.data.txt.strings = strings;
        for (size_t i = 0; i < in->data.txt.count; ++i) {
            strings[i].data = in->data.txt.str[i].str;
            strings[i].length = in->data.txt.str[i].len;
            if (!strings[i].data || strlen(strings[i].data) != strings[i].length) {
                goto malformed;
            }
        }
        break;
    case DNS_TYPE_SOA:
        view.data.soa.primary_server = in->data.soa.NamePrimaryServer.str;
        view.data.soa.administrator = in->data.soa.ZoneAdministratorEmail.str;
        view.data.soa.serial = in->data.soa.dwSerialNo;
        view.data.soa.refresh_seconds = in->data.soa.dwRefresh;
        view.data.soa.retry_seconds = in->data.soa.dwRetry;
        view.data.soa.expire_seconds = in->data.soa.dwExpire;
        view.data.soa.minimum_ttl_seconds = in->data.soa.dwMinimumTtl;
        break;
    default:
        dnsp_error_set(error, DNSP_ERROR_NOT_SUPPORTED, 0, 0, "Server returned unsupported RR type: %u", (unsigned)in->wType);
        return false;
    }

    if (dnsp_record_assign(record, &view, error)) {
        record->metadata.available = 1;
        record->metadata.flags = in->dwFlags;
        record->metadata.timestamp = in->dwTimeStamp;
        return true;
    }
    if (error->code != DNSP_ERROR_INVALID_ARGUMENT) {
        return false;
    }

malformed:
    dnsp_error_set(error, DNSP_ERROR_INVALID_RESPONSE, 0, 0, "Server returned invalid resource-record data");
    return false;
}



bool dnsp_address_equal(int family, const char *a, const char *b)
{
    unsigned char left[16], right[16];
    size_t size = family == AF_INET ? 4 : 16;

    return a && b && inet_pton(family, a, left) == 1 && inet_pton(family, b, right) == 1 &&
        memcmp(left, right, size) == 0;
}

static bool txt_equal(const dnsp_txt_data *a, const dnsp_txt_data *b)
{
    if (a->count != b->count || !valid_txt(a) || !valid_txt(b)) {
        return false;
    }

    for (size_t i = 0; i < a->count; ++i) {
        const dnsp_txt_string *x = &a->strings[i], *y = &b->strings[i];
        if (x->length != y->length || (x->length && memcmp(x->data, y->data, x->length) != 0)) {
            return false;
        }
    }
    return true;
}

bool dnsp_record_view_equal(const dnsp_record_view *a, const dnsp_record_view *b, bool compare_ttl)
{
    if (!a || !b) {
        return a == b;
    }
    if (a->type != b->type || (compare_ttl && a->ttl_seconds != b->ttl_seconds)) {
        return false;
    }

    const dnsp_record_data *x = &a->data, *y = &b->data;
    switch (a->type) {
    case DNSP_TYPE_A:
        return dnsp_address_equal(AF_INET, x->a.address, y->a.address);
    case DNSP_TYPE_AAAA:
        return dnsp_address_equal(AF_INET6, x->aaaa.address, y->aaaa.address);
    case DNSP_TYPE_CNAME:
        return dnsp_required_name_equal(x->cname.target, y->cname.target);
    case DNSP_TYPE_PTR:
        return dnsp_required_name_equal(x->ptr.target, y->ptr.target);
    case DNSP_TYPE_NS:
        return dnsp_required_name_equal(x->ns.target, y->ns.target);
    case DNSP_TYPE_MX:
        return x->mx.preference == y->mx.preference &&
            dnsp_required_name_equal(x->mx.exchange, y->mx.exchange);
    case DNSP_TYPE_SRV:
        return x->srv.priority == y->srv.priority && x->srv.weight == y->srv.weight &&
            x->srv.port == y->srv.port && dnsp_required_name_equal(x->srv.target, y->srv.target);
    case DNSP_TYPE_TXT:
        return txt_equal(&x->txt, &y->txt);
    case DNSP_TYPE_SOA:
        return x->soa.serial == y->soa.serial &&
            x->soa.refresh_seconds == y->soa.refresh_seconds &&
            x->soa.retry_seconds == y->soa.retry_seconds &&
            x->soa.expire_seconds == y->soa.expire_seconds &&
            x->soa.minimum_ttl_seconds == y->soa.minimum_ttl_seconds &&
            dnsp_required_name_equal(x->soa.primary_server, y->soa.primary_server) &&
            dnsp_required_name_equal(x->soa.administrator, y->soa.administrator);
    default:
        return false;
    }
}
