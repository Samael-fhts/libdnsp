/* SPDX-License-Identifier: GPL-3.0-or-later */
// This example is entirely local: it opens no connections and changes no DNS data.
#include "record_output.hpp"

#include <iostream>
#include <type_traits>
#include <utility>

using namespace dnsp_example;

int main()
{
    // Snapshots/records are movable, but Client must not move between workers.
    static_assert(!std::is_copy_constructible_v<Record>);
    static_assert(std::is_move_constructible_v<Record>);
    static_assert(std::is_move_constructible_v<Zone>);
    static_assert(!std::is_move_constructible_v<Client>);

    try {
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
