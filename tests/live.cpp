/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <chrono>
#include <arpa/inet.h>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <unistd.h>

using Client = std::unique_ptr<dnsp_client, decltype(&dnsp_client_close)>;
using Record = std::unique_ptr<dnsp_record, decltype(&dnsp_record_free)>;
using Records = std::unique_ptr<dnsp_record_list, decltype(&dnsp_record_list_free)>;
using Zones = std::unique_ptr<dnsp_zone_list, decltype(&dnsp_zone_list_free)>;
using Zone = std::unique_ptr<dnsp_zone, decltype(&dnsp_zone_free)>;
using Nodes = std::unique_ptr<dnsp_node_list, decltype(&dnsp_node_list_free)>;

static void check(const dnsp_error &error, const char *operation)
{
    if (error.code != DNSP_OK) {
        throw std::runtime_error(std::string(operation) + ": " + error.message + " (" + std::to_string(error.code) + ")");
    }
}

static void require(bool condition, const char *message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

static size_t fd_count()
{
    DIR *directory = opendir("/proc/self/fd");
    require(directory != nullptr, "Cannot inspect file descriptors");

    size_t count = 0;
    while (readdir(directory)) {
        ++count;
    }

    closedir(directory);
    return count;
}



static bool same_data(const dnsp_record_view &a, const dnsp_record_view &b)
{
    if (a.type != b.type) {
        return false;
    }

    switch (a.type) {
    case DNSP_TYPE_A:
    case DNSP_TYPE_AAAA:
        return std::strcmp(a.data.a.address, b.data.a.address) == 0;
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_PTR:
        return std::strcmp(a.data.cname.target, b.data.cname.target) == 0;
    case DNSP_TYPE_MX:
        return a.data.mx.preference == b.data.mx.preference &&
            std::strcmp(a.data.mx.exchange, b.data.mx.exchange) == 0;
    case DNSP_TYPE_SRV:
        return a.data.srv.priority == b.data.srv.priority && a.data.srv.weight == b.data.srv.weight &&
            a.data.srv.port == b.data.srv.port && std::strcmp(a.data.srv.target, b.data.srv.target) == 0;
    case DNSP_TYPE_TXT:
        if (a.data.txt.count != b.data.txt.count) {
            return false;
        }

        for (size_t i = 0; i < a.data.txt.count; ++i) {
            if (a.data.txt.strings[i].length != b.data.txt.strings[i].length ||
                std::memcmp(a.data.txt.strings[i].data, b.data.txt.strings[i].data,
                            a.data.txt.strings[i].length) != 0) {
                return false;
            }
        }

        return true;
    default:
        return false;
    }
}

static Record make(const dnsp_record_view &view)
{
    dnsp_error error{};
    Record record(dnsp_record_create(&view, &error), &dnsp_record_free);
    check(error, "record_create");
    return record;
}

static Records read(dnsp_client *client, const std::string &zone, const char *owner,
                     dnsp_record_type type = DNSP_TYPE_ALL)
{
    dnsp_error error{};
    Records result(dnsp_records_list(client, zone.c_str(), owner, type, &error), &dnsp_record_list_free);
    check(error, "records_list");
    for (size_t i = 0; i < dnsp_record_list_count(result.get()); ++i) {
        const auto *record = dnsp_record_list_get(result.get(), i, &error);
        check(error, "record_list_get");
        const auto *metadata = dnsp_record_get_metadata(record, &error);
        check(error, "record_get_metadata");
        require(metadata && metadata->available == 1, "Missing server metadata");
    }
    return result;
}

static void check_record_type(dnsp_client *client, const std::string &zone,
                              dnsp_record_type type)
{
    dnsp_error error{};
    const dnsp_txt_string txt[] = {{"first", 5}, {"second", 6}, {"", 0}};
    const dnsp_txt_string changed_txt[] = {{"changed", 7}, {"", 0}};
    dnsp_record_view view{};
    view.type = type;
    view.ttl_seconds = 300;
    std::string owner = "rr-" + std::to_string(type);
    switch (type) {
    case DNSP_TYPE_A:
        view.data.a.address = "192.0.2.10";
        break;
    case DNSP_TYPE_AAAA:
        view.data.aaaa.address = "2001:db8::10";
        break;
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_PTR:
        view.data.cname.target = "target.example.org.";
        break;
    case DNSP_TYPE_MX:
        view.data.mx = {10, "mail.example.org."};
        break;
    case DNSP_TYPE_SRV:
        view.data.srv = {10, 20, 389, "dc.example.org."};
        owner = "_ldap._tcp";
        break;
    case DNSP_TYPE_TXT:
        view.data.txt = {3, txt};
        break;
    }

    const std::string phase = "RR " + std::to_string(type) + " owner=" + owner;
    auto record = make(view);
    dnsp_record_add(client, zone.c_str(), owner.c_str(), record.get(), &error);
    check(error, (phase + " add").c_str());
    dnsp_record_add(client, zone.c_str(), owner.c_str(), record.get(), &error);
    require(error.code == DNSP_ERROR_ALREADY_EXISTS, (phase + " duplicate not detected").c_str());

    auto listed = read(client, zone, owner.c_str(), type);
    require(dnsp_record_list_count(listed.get()) == 1, (phase + " read-back count mismatch").c_str());
    const auto *old = dnsp_record_list_get(listed.get(), 0, &error);
    check(error, "record_list_get");
    dnsp_record_view actual{};
    dnsp_record_get(old, &actual, &error);
    check(error, "record_get");
    require(actual.type == type && actual.ttl_seconds == 300, (phase + " metadata mismatch").c_str());
    require(same_data(actual, view), (phase + " payload mismatch").c_str());

    dnsp_record_update_ttl(client, zone.c_str(), owner.c_str(), old, 600, &error);
    check(error, (phase + " TTL update").c_str());
    auto ttl = read(client, zone, owner.c_str(), type);
    const auto *current = dnsp_record_list_get(ttl.get(), 0, &error);
    check(error, "record_list_get");
    dnsp_record_get(current, &actual, &error);
    check(error, "record_get");
    require(actual.ttl_seconds == 600, (phase + " TTL mismatch").c_str());

    auto changed = view;
    switch (type) {
    case DNSP_TYPE_A:
        changed.data.a.address = "192.0.2.20";
        break;
    case DNSP_TYPE_AAAA:
        changed.data.aaaa.address = "2001:db8::20";
        break;
    case DNSP_TYPE_CNAME:
    case DNSP_TYPE_PTR:
        changed.data.cname.target = "changed.example.org.";
        break;
    case DNSP_TYPE_MX:
        changed.data.mx = {20, "mail2.example.org."};
        break;
    case DNSP_TYPE_SRV:
        changed.data.srv = {20, 30, 636, "dc2.example.org."};
        break;
    case DNSP_TYPE_TXT:
        changed.data.txt = {2, changed_txt};
        break;
    }

    auto replacement = make(changed);
    dnsp_record_update(client, zone.c_str(), owner.c_str(), old, replacement.get(), &error);
    check(error, (phase + " payload update").c_str());
    auto updated = read(client, zone, owner.c_str(), type);
    require(dnsp_record_list_count(updated.get()) == 1, (phase + " update duplicated RR").c_str());
    current = dnsp_record_list_get(updated.get(), 0, &error);
    check(error, "record_list_get");
    dnsp_record_get(current, &actual, &error);
    check(error, "record_get");
    require(same_data(actual, changed), (phase + " updated payload mismatch").c_str());

    if (type == DNSP_TYPE_A) {
        dnsp_record_rename_request rename{zone.c_str(), owner.c_str(), "renamed", current};
        const auto renamed = dnsp_record_rename(client, &rename, &error);
        check(error, "record_rename");
        require(renamed.add_new.state == DNSP_STEP_SUCCEEDED && renamed.delete_old.state == DNSP_STEP_SUCCEEDED,
                "Rename steps not confirmed");
        dnsp_record_delete(client, zone.c_str(), "renamed", replacement.get(), &error);
    } else {
        dnsp_record_delete(client, zone.c_str(), owner.c_str(), current, &error);
    }
    check(error, (phase + " delete").c_str());
    std::cout << phase << ": add/read/TTL/update/delete OK" << std::endl;
}



static void check_owner_names(dnsp_client *client, const std::string &zone,
                              const std::string &reverse_zone, const std::string &ip)
{
    dnsp_error error{};
    const auto relative_parent = "branch." + zone;
    const auto owner = "owner." + relative_parent;
    const auto absolute = owner + "." + zone + ".";
    const auto moved_owner = "moved." + relative_parent;
    const auto moved_absolute = moved_owner + "." + zone + ".";
    dnsp_record_view a{};
    a.type = DNSP_TYPE_A;
    a.data.a.address = ip.c_str();
    auto address = make(a);

    dnsp_address_ptr_request pair{zone.c_str(), absolute.c_str(), address.get(), reverse_zone.c_str()};
    const auto paired = dnsp_address_ptr_create(client, &pair, &error);
    check(error, "repeated-owner A/PTR create");
    require(paired.address.state == DNSP_STEP_SUCCEEDED && paired.ptr.state == DNSP_STEP_SUCCEEDED,
            "Repeated-owner A/PTR steps mismatch");
    require(dnsp_record_list_count(read(client, zone, absolute.c_str(), DNSP_TYPE_A).get()) == 1,
            "Repeated owner address missing");
    auto ptr = read(client, reverse_zone, "44", DNSP_TYPE_PTR);
    require(dnsp_record_list_count(ptr.get()) == 1, "Repeated-owner PTR missing");
    const auto *ptr_record = dnsp_record_list_get(ptr.get(), 0, &error);
    check(error, "repeated-owner PTR index");
    dnsp_record_view ptr_value{};
    dnsp_record_get(ptr_record, &ptr_value, &error);
    check(error, "repeated-owner PTR value");
    require(std::strcmp(ptr_value.data.ptr.target, absolute.c_str()) == 0, "PTR target names a different owner");

    dnsp_record_rename_request rename{zone.c_str(), absolute.c_str(), moved_absolute.c_str(), address.get()};
    const auto renamed = dnsp_record_rename(client, &rename, &error);
    check(error, "repeated-owner rename");
    require(renamed.add_new.state == DNSP_STEP_SUCCEEDED && renamed.delete_old.state == DNSP_STEP_SUCCEEDED,
            "Repeated-owner rename steps mismatch");
    require(dnsp_record_list_count(read(client, zone, moved_absolute.c_str(), DNSP_TYPE_A).get()) == 1,
            "Renamed repeated owner missing");

    const auto parent = relative_parent + "." + zone + ".";
    Nodes children(dnsp_nodes_list(client, zone.c_str(), parent.c_str(), &error), &dnsp_node_list_free);
    check(error, "repeated-owner children");
    bool found = false;
    for (size_t i = 0; i < dnsp_node_list_count(children.get()); ++i) {
        const auto node = dnsp_node_list_get(children.get(), i, &error);
        check(error, "repeated-owner child");
        found = found || std::strcmp(node.name, moved_owner.c_str()) == 0;
    }
    require(found, "Enumeration shortened a zone-relative owner");
    dnsp_record_delete(client, zone.c_str(), moved_absolute.c_str(), address.get(), &error);
    check(error, "repeated-owner delete");
    std::cout << "Repeated owner names, rename, navigation and matching PTR target OK" << std::endl;
}

int main(int argc, char **argv)
{
    if (argc < 3 || argc > 5 || (argc >= 4 && std::strcmp(argv[3], "--write") != 0)) {
        std::cerr << "Usage: dnsp_test_live SERVER CCACHE [--write [A|AAAA|CNAME|MX|PTR|SRV|TXT]]\n";
        return 2;
    }

    dnsp_record_type selected = DNSP_TYPE_ALL;
    if (argc == 5) {
        const struct { const char *name; dnsp_record_type type; } types[] = {
            {"A", DNSP_TYPE_A}, {"AAAA", DNSP_TYPE_AAAA}, {"CNAME", DNSP_TYPE_CNAME},
            {"MX", DNSP_TYPE_MX}, {"PTR", DNSP_TYPE_PTR}, {"SRV", DNSP_TYPE_SRV}, {"TXT", DNSP_TYPE_TXT},
        };
        for (const auto &type : types) {
            if (std::strcmp(argv[4], type.name) == 0) {
                selected = type.type;
                break;
            }
        }
        if (selected == DNSP_TYPE_ALL) {
            std::cerr << "Unknown RR type: " << argv[4] << '\n';
            return 2;
        }
    }

    Client client(nullptr, &dnsp_client_close);
    std::string forward_name, reverse_name, ipv6_zone;
    bool own_forward = false, own_reverse = false, own_ipv6 = false;
    bool cleanup_started = false;
    dnsp_error error{};
    dnsp_client_options options{};

    auto cleanup = [&] {
        if (cleanup_started || (!own_forward && !own_reverse && !own_ipv6)) {
            return;
        }
        cleanup_started = true;

        /* Lifetime checks deliberately close the client. A later assertion
         * must not skip cleanup merely because the connection was closed.
         */
        if (!client) {
            dnsp_error reconnect_error{};
            client.reset(dnsp_client_open(&options, &reconnect_error));
            if (!client) {
                std::cerr << "Cannot reconnect for cleanup: " << reconnect_error.message
                          << "; inspect test zones: " << forward_name << ' '
                          << reverse_name << ' ' << ipv6_zone << '\n';
                return;
            }
        }

        if (own_forward) {
            dnsp_zone_delete(client.get(), forward_name.c_str(), &error);
            if (error.code != DNSP_OK) {
                std::cerr << "Cleanup failed for " << forward_name << ": " << error.message << '\n';
            } else {
                own_forward = false;
            }
        }
        if (own_reverse) {
            dnsp_zone_delete(client.get(), reverse_name.c_str(), &error);
            if (error.code != DNSP_OK) {
                std::cerr << "Cleanup failed for " << reverse_name << ": " << error.message << '\n';
            } else {
                own_reverse = false;
            }
        }
        if (own_ipv6) {
            dnsp_zone_delete(client.get(), ipv6_zone.c_str(), &error);
            if (error.code != DNSP_OK) {
                std::cerr << "Cleanup failed for " << ipv6_zone << ": " << error.message << '\n';
            } else {
                own_ipv6 = false;
            }
        }
    };

    try {
        options.server = argv[1];
        options.auth_type = DNSP_AUTH_KERBEROS;
        options.auth.kerberos.ccache_name = argv[2];
        options.connect_timeout_ms = 15000;
        options.request_timeout_ms = 15000;

        client.reset(dnsp_client_open(&options, &error));
        check(error, "client_open");

        Zones zones(dnsp_zones_list(client.get(), &error), &dnsp_zone_list_free);
        check(error, "zones_list");
        std::cout << "Zones: " << dnsp_zone_list_count(zones.get()) << std::endl;
        for (size_t i = 0; i < dnsp_zone_list_count(zones.get()); ++i) {
            const auto summary = dnsp_zone_list_get(zones.get(), i, &error);
            check(error, "zone_list_get");
            Zone zone(dnsp_zone_query(client.get(), summary.name, &error), &dnsp_zone_free);
            check(error, "zone_query");
            const auto info = dnsp_zone_get_info(zone.get(), &error);
            check(error, "zone_get_info");
            const auto *properties = dnsp_zone_get_properties(zone.get(), &error);
            check(error, "zone_get_properties");
            require(properties != nullptr, "Missing zone properties");
            std::cout << "  " << info.name << " type=" << info.type << " reverse=" << unsigned(info.is_reverse) << std::endl;
        }

        const auto descriptors = fd_count();
        for (int i = 0; i < 12; ++i) {
            Client another(dnsp_client_open(&options, &error), &dnsp_client_close);
            check(error, "repeated client_open");
            Zones snapshot(dnsp_zones_list(another.get(), &error), &dnsp_zone_list_free);
            check(error, "repeated zones_list");
        }
        require(fd_count() == descriptors, "Connection file descriptor leak");
        if (argc == 3) {
            return 0;
        }

        const auto stamp = std::chrono::system_clock::now().time_since_epoch().count();
        forward_name = "dnsp-it-" + std::to_string(getpid()) + "-" + std::to_string(stamp) + ".invalid";
        dnsp_zone_create_options create{};
        create.name = forward_name.c_str();
        auto created = dnsp_zone_create(client.get(), &create, &error);
        own_forward = created.create.state == DNSP_STEP_SUCCEEDED;
        check(error, "zone_create");
        require(own_forward, "Zone creation not confirmed");
        std::cout << "Created test zone: " << forward_name << std::endl;

        const auto missing_zone = "missing." + forward_name;
        Records missing(dnsp_records_list(client.get(), missing_zone.c_str(), "@", DNSP_TYPE_ALL, &error),
                        &dnsp_record_list_free);
        require(!missing && error.code == DNSP_ERROR_ZONE_NOT_FOUND, "Missing zone misclassified");
        missing.reset(dnsp_records_list(client.get(), forward_name.c_str(), "absent", DNSP_TYPE_ALL, &error));
        require(!missing && error.code == DNSP_ERROR_NODE_NOT_FOUND, "Missing owner misclassified");

        auto apex = read(client.get(), forward_name, "@");
        require(dnsp_record_list_count(apex.get()) >= 2, "Missing initial NS/SOA");
        for (size_t i = 0; i < dnsp_record_list_count(apex.get()); ++i) {
            const auto *r = dnsp_record_list_get(apex.get(), i, &error);
            check(error, "record_list_get");
            dnsp_record_view view{};
            dnsp_record_get(r, &view, &error);
            check(error, "record_get");
            if (view.type == DNSP_TYPE_NS || view.type == DNSP_TYPE_SOA) {
                auto changed = view;
                if (view.type == DNSP_TYPE_NS) {
                    changed.data.ns.target = "placeholder.invalid.";
                } else {
                    changed.data.soa.serial += 1;
                }

                auto replacement = make(changed);
                dnsp_record_update(client.get(), forward_name.c_str(), "@", r, replacement.get(), &error);
                require(error.code == DNSP_ERROR_NOT_SUPPORTED &&
                        error.source == DNSP_ERROR_SOURCE_NONE && error.native_code == 0,
                        "NS/SOA editing stub did not report NOT_SUPPORTED");
                dnsp_record_update_ttl(client.get(), forward_name.c_str(), "@", r, 123, &error);
                require(error.code == DNSP_ERROR_NOT_SUPPORTED, "NS/SOA write not rejected");
            }
        }

        for (dnsp_record_type type : {DNSP_TYPE_A, DNSP_TYPE_AAAA, DNSP_TYPE_CNAME, DNSP_TYPE_MX,
                                      DNSP_TYPE_PTR, DNSP_TYPE_SRV, DNSP_TYPE_TXT}) {
            if (selected == DNSP_TYPE_ALL || selected == type) {
                check_record_type(client.get(), forward_name, type);
            }
        }
        if (selected != DNSP_TYPE_ALL) {
            cleanup();
            require(!own_forward, "Test-zone cleanup incomplete");
            return 0;
        }

        // Tree node with both its own RR and a descendant: exercises record_count.
        dnsp_record_view a{};
        a.type = DNSP_TYPE_A;
        a.data.a.address = "192.0.2.30";
        auto tree_record = make(a);
        for (const char *owner : {"branch", "leaf.branch"}) {
            dnsp_record_add(client.get(), forward_name.c_str(), owner, tree_record.get(), &error);
            check(error, "tree add");
        }
        Nodes nodes(dnsp_nodes_list(client.get(), forward_name.c_str(), "@", &error), &dnsp_node_list_free);
        check(error, "nodes_list");
        bool branch_found = false;
        for (size_t i = 0; i < dnsp_node_list_count(nodes.get()); ++i) {
            const auto node = dnsp_node_list_get(nodes.get(), i, &error);
            check(error, "node_list_get");
            if (std::strcmp(node.name, "branch") == 0) {
                branch_found = true;
                require(node.child_count == 1 && node.record_count == 1, "Branch metadata mismatch");
            }
        }
        require(branch_found, "Branch not enumerated");

        auto empty_filter = read(client.get(), forward_name, "branch", DNSP_TYPE_TXT);
        require(dnsp_record_list_count(empty_filter.get()) == 0, "Empty type filter failed");
        Nodes leaf(dnsp_nodes_list(client.get(), forward_name.c_str(), "leaf.branch", &error), &dnsp_node_list_free);
        check(error, "leaf children");
        require(dnsp_node_list_count(leaf.get()) == 0, "Leaf has unexpected children");

        dnsp_record_add(client.get(), missing_zone.c_str(), "@", tree_record.get(), &error);
        require(error.code == DNSP_ERROR_ZONE_NOT_FOUND, "Write missing zone misclassified");
        dnsp_record_add(client.get(), forward_name.c_str(), "outside.invalid.", tree_record.get(), &error);
        require(error.code == DNSP_ERROR_INVALID_ARGUMENT, "Out-of-zone absolute owner accepted");

        dnsp_record_add(client.get(), forward_name.c_str(), "destination", tree_record.get(), &error);
        check(error, "rename destination setup");
        dnsp_record_rename_request conflict{forward_name.c_str(), "branch", "destination", tree_record.get()};
        const auto failed_rename = dnsp_record_rename(client.get(), &conflict, &error);
        require(error.code == DNSP_ERROR_ALREADY_EXISTS && failed_rename.add_new.state == DNSP_STEP_FAILED &&
                failed_rename.delete_old.state == DNSP_STEP_NOT_STARTED, "Rename continued after add failure");
        require(dnsp_record_list_count(read(client.get(), forward_name, "branch").get()) == 1,
                "Failed rename deleted original");

        // Never take ownership of a pre-existing reverse zone.
        int octet = -1;
        for (int candidate = 0; candidate < 256; ++candidate) {
            const int n = (candidate + getpid()) % 256;
            reverse_name = std::to_string(n) + ".18.198.in-addr.arpa";
            Zone existing(dnsp_zone_query(client.get(), reverse_name.c_str(), &error), &dnsp_zone_free);
            if (existing) {
                continue;
            }
            if (error.code != DNSP_ERROR_ZONE_NOT_FOUND) {
                check(error, "reverse-zone preflight");
            }

            create.name = reverse_name.c_str();
            created = dnsp_zone_create(client.get(), &create, &error);
            own_reverse = created.create.state == DNSP_STEP_SUCCEEDED;
            if (error.code == DNSP_ERROR_ALREADY_EXISTS) {
                continue;
            }
            check(error, "reverse-zone create");
            octet = n;
            break;
        }

        require(own_reverse && octet >= 0, "Could not allocate a test reverse zone");
        const auto ip = "198.18." + std::to_string(octet) + ".42";
        a.data.a.address = ip.c_str();
        auto address = make(a);
        dnsp_address_ptr_request pair{forward_name.c_str(), "with-ptr", address.get(), nullptr};
        const auto paired = dnsp_address_ptr_create(client.get(), &pair, &error);
        check(error, "address_ptr_create");
        require(paired.address.state == DNSP_STEP_SUCCEEDED && paired.ptr.state == DNSP_STEP_SUCCEEDED, "PTR steps mismatch");
        auto ptr = read(client.get(), reverse_name, "42", DNSP_TYPE_PTR);
        require(dnsp_record_list_count(ptr.get()) == 1, "PTR read-back missing");

        dnsp_record_view ptr_view{};
        const auto partial_target = "partial." + forward_name + ".";
        ptr_view.type = DNSP_TYPE_PTR;
        ptr_view.data.ptr.target = partial_target.c_str();
        auto preexisting_ptr = make(ptr_view);
        dnsp_record_add(client.get(), reverse_name.c_str(), "43", preexisting_ptr.get(), &error);
        check(error, "partial PTR setup");
        const auto partial_ip = "198.18." + std::to_string(octet) + ".43";
        a.data.a.address = partial_ip.c_str();
        auto partial_address = make(a);
        pair = {forward_name.c_str(), "partial", partial_address.get(), reverse_name.c_str()};
        const auto partial = dnsp_address_ptr_create(client.get(), &pair, &error);
        require(error.code == DNSP_ERROR_PARTIAL_SUCCESS && partial.address.state == DNSP_STEP_SUCCEEDED &&
                partial.ptr.state == DNSP_STEP_FAILED && partial.ptr.error.code == DNSP_ERROR_ALREADY_EXISTS,
                "Partial compound result lost step details");
        require(dnsp_record_list_count(read(client.get(), forward_name, "partial").get()) == 1,
                "Partial operation rolled back address");
        std::cout << "Automatic reverse-zone selection and PTR creation OK" << std::endl;

        check_owner_names(client.get(), forward_name, reverse_name,
                          "198.18." + std::to_string(octet) + ".44");

        char ip6[80];
        std::snprintf(ip6, sizeof(ip6), "2001:db8:%x:%x::42", unsigned(getpid()) & 0xffff,
                      unsigned(stamp) & 0xffff);
        unsigned char bytes[16];
        require(inet_pton(AF_INET6, ip6, bytes) == 1, "Invalid test IPv6 address");
        const char hex[] = "0123456789abcdef";
        for (int i = 15; i >= 0; --i) {
            ipv6_zone += hex[bytes[i] & 15];
            ipv6_zone += '.';
            ipv6_zone += hex[bytes[i] >> 4];
            ipv6_zone += '.';
        }
        ipv6_zone += "ip6.arpa";
        Zone existing6(dnsp_zone_query(client.get(), ipv6_zone.c_str(), &error), &dnsp_zone_free);
        require(!existing6 && error.code == DNSP_ERROR_ZONE_NOT_FOUND, "Test IPv6 zone already exists");

        create.name = ipv6_zone.c_str();
        created = dnsp_zone_create(client.get(), &create, &error);
        own_ipv6 = created.create.state == DNSP_STEP_SUCCEEDED;
        check(error, "IPv6 reverse-zone create");

        dnsp_record_view aaaa{};
        aaaa.type = DNSP_TYPE_AAAA;
        aaaa.data.aaaa.address = ip6;
        auto address6 = make(aaaa);
        pair = {forward_name.c_str(), "with-ptr6", address6.get(), nullptr};
        const auto paired6 = dnsp_address_ptr_create(client.get(), &pair, &error);
        check(error, "IPv6 address_ptr_create");
        require(paired6.address.state == DNSP_STEP_SUCCEEDED && paired6.ptr.state == DNSP_STEP_SUCCEEDED,
                "IPv6 compound steps failed");
        auto ptr6 = read(client.get(), ipv6_zone, "@", DNSP_TYPE_PTR);
        require(dnsp_record_list_count(ptr6.get()) == 1, "IPv6 PTR missing");
        std::cout << "AAAA plus PTR and reverse-zone apex OK" << std::endl;

        // Results survive client close, including nested borrowed views.
        auto snapshot = read(client.get(), forward_name, "branch", DNSP_TYPE_A);
        client.reset();
        const auto *saved = dnsp_record_list_get(snapshot.get(), 0, &error);
        check(error, "snapshot index after close");
        dnsp_record_view saved_view{};
        dnsp_record_get(saved, &saved_view, &error);
        check(error, "snapshot view after close");
        require(std::strcmp(saved_view.data.a.address, "192.0.2.30") == 0, "Snapshot invalidated by close");
        const auto *metadata = dnsp_record_get_metadata(saved, &error);
        check(error, "metadata after close");
        require(metadata && metadata->available == 1, "Metadata invalidated by close");
        client.reset(dnsp_client_open(&options, &error));
        check(error, "client reopen for cleanup");
        cleanup();
        require(!own_forward && !own_reverse && !own_ipv6, "Test-zone cleanup incomplete");
        std::cout << "Live CRUD/lifetime tests passed; test zones removed" << std::endl;
        return 0;
    } catch (const std::exception &exception) {
        std::cerr << exception.what() << std::endl;
        cleanup();
        return 1;
    }
}
