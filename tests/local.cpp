/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <string>

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
            std::abort(); \
        } \
    } while (false)

using Record = std::unique_ptr<dnsp_record, decltype(&dnsp_record_free)>;

static void success(const dnsp_error &error)
{
    if (error.code != DNSP_OK) {
        std::fprintf(stderr, "Expected DNSP_OK, got %s: %s\n",
                     dnsp_status_name(error.code), error.message);
    }

    CHECK(error.code == DNSP_OK);
    CHECK(error.source == DNSP_ERROR_SOURCE_NONE);
    CHECK(error.native_code == 0);
    CHECK(error.message[0] == '\0');
}

static Record make(const dnsp_record_view &input)
{
    dnsp_error error{};
    Record record(dnsp_record_create(&input, &error), &dnsp_record_free);

    success(error);
    CHECK(record);
    return record;
}

static void null_contract()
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

    CHECK(dnsp_record_create(nullptr, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    dnsp_record_view output{};
    output.type = DNSP_TYPE_A;
    dnsp_record_get(nullptr, &output, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT && output.type == 0);
    auto info = dnsp_zone_list_get(nullptr, 0, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT && info.name == nullptr);
    CHECK(dnsp_zone_get_properties(nullptr, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(dnsp_zone_get_properties(nullptr, nullptr) == nullptr);
    CHECK(dnsp_record_get_metadata(nullptr, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(dnsp_record_get_metadata(nullptr, nullptr) == nullptr);

    auto renamed = dnsp_record_rename(nullptr, nullptr, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(renamed.add_new.state == DNSP_STEP_NOT_STARTED);
    CHECK(renamed.delete_old.state == DNSP_STEP_NOT_STARTED);
    auto pair = dnsp_address_ptr_create(nullptr, nullptr, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(pair.address.state == DNSP_STEP_NOT_STARTED);
    CHECK(pair.ptr.state == DNSP_STEP_NOT_STARTED);
}

static void deep_copy()
{
    char address[] = "192.0.2.10";
    dnsp_record_view input{};
    input.type = DNSP_TYPE_A;
    input.ttl_seconds = 300;
    input.data.a.address = address;
    auto record = make(input);

    address[0] = '9';
    dnsp_error error{};
    dnsp_record_view output{};
    dnsp_record_get(record.get(), &output, &error);
    success(error);
    CHECK(std::strcmp(output.data.a.address, "192.0.2.10") == 0);
    CHECK(output.ttl_seconds == 300);
    const auto *metadata = dnsp_record_get_metadata(record.get(), &error);
    success(error);
    CHECK(metadata && metadata->available == 0 && metadata->flags == 0 && metadata->timestamp == 0);
    CHECK(dnsp_record_get_metadata(record.get(), nullptr) == nullptr);
}

static void self_assignment()
{
    dnsp_record_view input{};
    input.type = DNSP_TYPE_MX;
    input.data.mx = {10, "Mail.Example.Org"};
    auto record = make(input);
    dnsp_error error{};
    dnsp_record_view output{};

    dnsp_record_get(record.get(), &output, &error);
    success(error);
    dnsp_record_set(record.get(), &output, &error);
    success(error);
    dnsp_record_get(record.get(), &output, &error);
    success(error);
    CHECK(output.type == DNSP_TYPE_MX);
    CHECK(output.data.mx.preference == 10);
    CHECK(std::strcmp(output.data.mx.exchange, "mail.example.org.") == 0);
}

static void failed_set()
{
    dnsp_record_view input{};
    input.type = DNSP_TYPE_A;
    input.data.a.address = "192.0.2.10";
    auto record = make(input);
    dnsp_error error{};
    dnsp_record_view output{};
    dnsp_record_get(record.get(), &output, &error);
    success(error);
    const char *old_address = output.data.a.address;

    input.data.a.address = "not-an-address";
    dnsp_record_set(record.get(), &input, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(std::strcmp(old_address, "192.0.2.10") == 0);
    dnsp_record_get(record.get(), &output, &error);
    success(error);
    CHECK(output.type == DNSP_TYPE_A);
    CHECK(output.data.a.address == old_address);
}

static void record_types()
{
    for (dnsp_record_type type : {DNSP_TYPE_AAAA, DNSP_TYPE_CNAME, DNSP_TYPE_PTR,
                                  DNSP_TYPE_NS, DNSP_TYPE_MX, DNSP_TYPE_SRV, DNSP_TYPE_SOA}) {
        dnsp_record_view input{};
        input.type = type;
        input.ttl_seconds = 1234;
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
            input.data.soa = {"Ns.Example.Org", "Hostmaster.Example.Org", 42, 100, 200, 300, 400};
            break;
        }

        auto record = make(input);
        dnsp_error error{};
        dnsp_record_view output{};
        dnsp_record_get(record.get(), &output, &error);
        success(error);
        CHECK(output.type == type && output.ttl_seconds == 1234);
        switch (type) {
        case DNSP_TYPE_AAAA:
            CHECK(std::strcmp(output.data.aaaa.address, "2001:db8::1") == 0);
            break;
        case DNSP_TYPE_CNAME:
        case DNSP_TYPE_PTR:
        case DNSP_TYPE_NS:
            CHECK(std::strcmp(output.data.cname.target, "host.example.org.") == 0);
            break;
        case DNSP_TYPE_MX:
            CHECK(output.data.mx.preference == 10);
            CHECK(std::strcmp(output.data.mx.exchange, "mail.example.org.") == 0);
            break;
        case DNSP_TYPE_SRV:
            CHECK(output.data.srv.priority == 10 && output.data.srv.weight == 20);
            CHECK(output.data.srv.port == 389);
            CHECK(std::strcmp(output.data.srv.target, "dc.example.org.") == 0);
            break;
        case DNSP_TYPE_SOA:
            CHECK(std::strcmp(output.data.soa.primary_server, "ns.example.org.") == 0);
            CHECK(std::strcmp(output.data.soa.administrator, "hostmaster.example.org.") == 0);
            CHECK(output.data.soa.serial == 42 && output.data.soa.refresh_seconds == 100);
            CHECK(output.data.soa.retry_seconds == 200 && output.data.soa.expire_seconds == 300);
            CHECK(output.data.soa.minimum_ttl_seconds == 400);
            break;
        }
    }
}

static void txt_validation()
{
    char nonterminated[] = {'a', 'b', 'c'};
    dnsp_txt_string parts[] = {{nonterminated, sizeof(nonterminated)}, {nullptr, 0}};
    dnsp_record_view input{};
    input.type = DNSP_TYPE_TXT;
    input.data.txt = {2, parts};
    auto record = make(input);
    nonterminated[0] = 'z';
    parts[0].length = 1;

    dnsp_error error{};
    dnsp_record_view output{};
    dnsp_record_get(record.get(), &output, &error);
    success(error);
    CHECK(output.data.txt.count == 2);
    CHECK(output.data.txt.strings[0].length == 3);
    CHECK(std::memcmp(output.data.txt.strings[0].data, "abc", 3) == 0);
    CHECK(output.data.txt.strings[1].length == 0);

    const char embedded[] = {'a', 0, 'b'};
    parts[0] = {embedded, sizeof(embedded)};
    dnsp_record_set(record.get(), &input, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    CHECK(std::memcmp(output.data.txt.strings[0].data, "abc", 3) == 0);

    std::string boundary(255, 'x');
    dnsp_txt_string part{boundary.data(), boundary.size()};
    input.data.txt = {1, &part};
    dnsp_record_set(record.get(), &input, &error);
    success(error);
    part.length = 256;
    dnsp_record_set(record.get(), &input, &error);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
    input.data.txt.count = 256;
    CHECK(dnsp_record_create(&input, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_INVALID_ARGUMENT);
}

static void status_reset()
{
    dnsp_error error{};
    dnsp_record_view input{};
    input.type = 9999;
    CHECK(dnsp_record_create(&input, &error) == nullptr);
    CHECK(error.code == DNSP_ERROR_NOT_SUPPORTED);

    input.type = DNSP_TYPE_A;
    input.data.a.address = "192.0.2.1";
    Record record(dnsp_record_create(&input, &error), &dnsp_record_free);
    success(error);
    CHECK(record);
    CHECK(std::strcmp(dnsp_status_name(DNSP_OK), "DNSP_OK") == 0);
    CHECK(std::strcmp(dnsp_status_name(9999), "DNSP_ERROR_UNKNOWN") == 0);
}



int main(int argc, char **argv)
{
    const struct {
        const char *name;
        void (*run)();
    } cases[] = {
        {"null_contract", null_contract},
        {"deep_copy", deep_copy},
        {"self_assignment", self_assignment},
        {"failed_set", failed_set},
        {"record_types", record_types},
        {"txt_validation", txt_validation},
        {"status_reset", status_reset},
    };

    if (argc == 2) {
        for (const auto &test : cases) {
            if (std::strcmp(argv[1], test.name) == 0) {
                test.run();
                return 0;
            }
        }
    }

    std::fprintf(stderr, "Usage: dnsp_test_local CASE (see ctest -N)\n");
    return 2;
}
