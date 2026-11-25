/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::abort(); \
        } \
    } while (false)

static void success(const dnsp_error &error)
{
    CHECK(error.code == DNSP_OK);
    CHECK(error.source == DNSP_ERROR_SOURCE_NONE);
    CHECK(error.native_code == 0);
    CHECK(error.message[0] == '\0');
}



int main()
{
    dnsp_error error{};

    CHECK(dnsp_client_open(nullptr, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);

    dnsp_client_close(nullptr);
    dnsp_record_free(nullptr);
    dnsp_zone_free(nullptr);
    dnsp_zone_list_free(nullptr);
    dnsp_node_list_free(nullptr);
    dnsp_record_list_free(nullptr);
    CHECK(dnsp_zone_list_count(nullptr) == 0);
    CHECK(dnsp_node_list_count(nullptr) == 0);
    CHECK(dnsp_record_list_count(nullptr) == 0);

    CHECK(std::strcmp(dnsp_status_name(DNSP_OK), "DNSP_OK") == 0);
    CHECK(std::strcmp(dnsp_status_name(9999), "DNSP_ERROR_UNKNOWN") == 0);

    char address[] = "192.0.2.10";
    dnsp_record_view input{};
    input.type = DNSP_TYPE_A;
    input.ttl_seconds = 300;
    input.data.a.address = address;

    auto *record = dnsp_record_create(&input, &error);
    success(error);
    CHECK(record != nullptr);

    address[0] = '9';
    dnsp_record_view output{};
    dnsp_record_get(record, &output, &error);
    success(error);
    CHECK(std::strcmp(output.data.a.address, "192.0.2.10") == 0);
    CHECK(output.ttl_seconds == 300);

    dnsp_record_set(record, &output, &error); // A view of this very object.
    success(error);
    dnsp_record_get(record, &output, &error);

    const char *old_address = output.data.a.address;
    input.data.a.address = "not-an-address";
    dnsp_record_set(record, &input, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(std::strcmp(old_address, "192.0.2.10") == 0); // Failed set preserves views.
    dnsp_record_free(record);

    for (dnsp_record_type type : {DNSP_TYPE_AAAA, DNSP_TYPE_CNAME, DNSP_TYPE_PTR,
                                  DNSP_TYPE_NS, DNSP_TYPE_MX, DNSP_TYPE_SRV, DNSP_TYPE_SOA}) {
        input = {};
        input.type = type;
        switch (type) {
        case DNSP_TYPE_AAAA:
            input.data.aaaa.address = "2001:DB8:0:0::1";
            break;
        case DNSP_TYPE_CNAME:
        case DNSP_TYPE_PTR:
        case DNSP_TYPE_NS:
            input.data.cname.target = "Host.Example.Org";
            break;
        case DNSP_TYPE_MX:
            input.data.mx = {10, "Mail.Example.Org"};
            break;
        case DNSP_TYPE_SRV:
            input.data.srv = {10, 20, 389, "Dc.Example.Org"};
            break;
        case DNSP_TYPE_SOA:
            input.data.soa.primary_server = "Ns.Example.Org";
            input.data.soa.administrator = "Hostmaster.Example.Org";
            input.data.soa.serial = 42;
            break;
        }

        record = dnsp_record_create(&input, &error);
        success(error);
        CHECK(record);
        dnsp_record_get(record, &output, &error);
        success(error);
        CHECK(output.type == type);
        if (type == DNSP_TYPE_AAAA) {
            CHECK(std::strcmp(output.data.aaaa.address, "2001:db8::1") == 0);
        }
        if (type == DNSP_TYPE_CNAME) {
            CHECK(std::strcmp(output.data.cname.target, "host.example.org.") == 0);
        }

        dnsp_record_free(record);
    }

    const char nonterminated[] = {'a', 'b', 'c'};
    dnsp_txt_string parts[] = {{nonterminated, sizeof(nonterminated)}, {nullptr, 0}};
    input = {};
    input.type = DNSP_TYPE_TXT;
    input.data.txt = {2, parts};
    record = dnsp_record_create(&input, &error);
    success(error);
    dnsp_record_get(record, &output, &error);
    success(error);
    CHECK(output.data.txt.count == 2);
    CHECK(output.data.txt.strings[0].length == 3);
    CHECK(std::memcmp(output.data.txt.strings[0].data, "abc", 3) == 0);
    CHECK(output.data.txt.strings[1].length == 0);

    const char embedded[] = {'a', 0, 'b'};
    parts[0] = {embedded, sizeof(embedded)};
    dnsp_record_set(record, &input, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    dnsp_record_free(record);

    input.type = 9999;
    CHECK(dnsp_record_create(&input, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);

    CHECK(dnsp_record_create(nullptr, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    output.type = DNSP_TYPE_A;
    dnsp_record_get(nullptr, &output, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT && output.type == 0);

    auto info = dnsp_zone_list_get(nullptr, 0, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT && info.name == nullptr);

    auto renamed = dnsp_record_rename(nullptr, nullptr, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(renamed.add_new.state == DNSP_STEP_NOT_STARTED && renamed.delete_old.state == DNSP_STEP_NOT_STARTED);

    auto pair = dnsp_address_ptr_create(nullptr, nullptr, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(pair.address.state == DNSP_STEP_NOT_STARTED && pair.ptr.state == DNSP_STEP_NOT_STARTED);

    std::puts("Local ownership, copy, validation and error tests passed");
}
