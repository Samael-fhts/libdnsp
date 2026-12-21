/* SPDX-License-Identifier: GPL-3.0-or-later */
// This example is entirely local: it opens no connections and changes no DNS data.
#include "record_output.hpp"

#include <iostream>
#include <type_traits>
#include <utility>

using namespace dnsp_example;

static void compare_zone_views()
{
    // Two observations on one server. Only the pause flag changed.
    dnsp_zone_info before{};
    before.name = "example.org";
    before.type = DNSP_ZONE_TYPE_PRIMARY;
    auto after = before;
    after.name = "Example.ORG.";
    after.is_paused = 1;

    if (dnsp_name_equal(before.name, after.name) && !dnsp_zone_info_equal(&before, &after)) {
        std::cout << "Same zone name, different zone information\n";
    }

    // Extended properties are a separate view, with no zone name of their own.
    const char *old_servers[] = {"192.0.2.1", "2001:0DB8:0:0:0:0:0:1"};
    const char *new_servers[] = {"192.0.2.1", "2001:db8::1"};
    dnsp_zone_properties previous{}, current{};
    previous.aging.scavenge_servers = {2, old_servers};
    current.aging.scavenge_servers = {2, new_servers};
    if (dnsp_zone_properties_equal(&previous, &current)) {
        std::cout << "Same zone properties despite different IPv6 spelling\n";
    }
}

static void compare_record_snapshots()
{
    // Simulate two reads of one record at the same owner across a refresh.
    RecordSnapshot before{Record::a("192.0.2.10", 300), {1, DNSP_RECORD_RANK_ZONE, 3700000}};
    RecordSnapshot after{before.value.clone(), before.metadata};
    ++after.metadata.timestamp;

    const auto a = before.value.view();
    const auto b = after.value.view();
    if (dnsp_record_view_equal(&a, &b, true) &&
        !dnsp_record_metadata_equal(&before.metadata, &after.metadata)) {
        std::cout << "Same record value and TTL, different metadata\n";
    }
}

int main()
{
    // Snapshots/records are movable, but Client must not move between workers.
    static_assert(!std::is_copy_constructible_v<Record>);
    static_assert(std::is_move_constructible_v<Record>);
    static_assert(std::is_move_constructible_v<Zone>);
    static_assert(!std::is_move_constructible_v<Client>);

    try {
        compare_zone_views();
        compare_record_snapshots();

        auto original = Record::a("192.0.2.10", 300);
        auto independent = original.clone(); // Not an alias of original.

        // The view is borrowed. set() copies the replacement first, so passing
        // this record's own view is safe. Obtain a NEW view after set().
        const auto current = original.view();
        auto replacement = current;
        replacement.ttl_seconds = 600;
        if (!dnsp_record_view_equal(&current, &replacement, true) &&
            dnsp_record_view_equal(&current, &replacement, false)) {
            std::cout << "Only the TTL changed\n";
        }
        original.set(replacement);
        print_record(std::cout, original);    // TTL 600.
        print_record(std::cout, independent); // TTL is still 300.

        auto moved = std::move(independent);
        print_record(std::cout, moved);
        // independent is now moved-from; do not call its methods.

        auto ipv6 = Record::aaaa("2001:db8::10");
        auto alias = Record::cname("target.example.org");
        auto mail = Record::mx(10, "mail.example.org.");
        auto service = Record::srv(0, 100, 389, "dc.example.org.");
        auto pointer = Record::ptr("host.example.org.");
        auto text = Record::txt({"first part", "second part", ""});
        print_record(std::cout, ipv6);
        print_record(std::cout, alias); // target.example.org. is an absolute name.
        print_record(std::cout, mail);
        print_record(std::cout, service);
        print_record(std::cout, pointer);
        print_record(std::cout, text);

        // The error retains the original structured diagnostics, not only what().
        try {
            auto invalid = Record::a("this-is-not-an-ip");
            (void)invalid;
        } catch (const Error &error) {
            if (error.detail().code != DNSP_ERROR_INVALID_ARGUMENT) {
                throw;
            }
            std::cout << "Expected local validation error: " << error.what() << '\n';
        }
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }

    // All Records are released, including on exceptions. No free() is needed.
    return 0;
}
