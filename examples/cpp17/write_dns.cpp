/* SPDX-License-Identifier: GPL-3.0-or-later */
// Explicit opt-in CRUD in a NEW *.invalid zone. Destructors never delete DNS data.
#include "record_output.hpp"

#include <algorithm>
#include <cctype>
#include <iostream>

using namespace dnsp_example;

static const char *step_name(dnsp_step_state state)
{
    switch (state) {
    case DNSP_STEP_NOT_STARTED:
        return "NOT_STARTED";
    case DNSP_STEP_SUCCEEDED:
        return "SUCCEEDED";
    case DNSP_STEP_FAILED:
        return "FAILED";
    case DNSP_STEP_OUTCOME_UNKNOWN:
        return "OUTCOME_UNKNOWN";
    default:
        return "UNKNOWN_STEP_STATE";
    }
}

static void print_step(const char *name, const dnsp_step_result &step)
{
    std::cerr << name << ": " << step_name(step.state) << ' '
              << dnsp_status_name(step.error.code) << ' ' << step.error.message << '\n';
}

static std::string new_zone_name(const char *input)
{
    std::string name(input);
    if (!name.empty() && name.back() == '.') {
        name.pop_back();
    }
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char ch) {
        return static_cast<char>(std::tolower(ch));
    });
    const std::string suffix = ".invalid";
    if (name.size() <= suffix.size() ||
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
        throw std::invalid_argument("Use a NEW zone below .invalid, e.g. cpp17-demo-unique.invalid");
    }
    return name;
}

int main(int argc, char **argv)
{
    // Check the flag BEFORE connecting or issuing any requests, especially writes.
    if (argc != 5 || std::string(argv[4]) != "--write") {
        std::cerr << "Usage: dnsp_cpp17_write_dns SERVER CCACHE NEW_ZONE.invalid --write\n"
                  << "Creates and deletes a whole NEW demonstration zone.\n";
        return 2;
    }

    std::string zone_name;
    bool create_attempted = false;
    bool created = false;
    try {
        zone_name = new_zone_name(argv[3]);
        Client client(argv[1], argv[2]);

        // Never take ownership of an existing zone or use it for the demonstration.
        const auto zones = client.list_zones();
        for (size_t i = 0; i < zones.size(); ++i) {
            if (zones.at(i).name == zone_name) {
                throw std::runtime_error("Zone already exists; choose a different NEW name");
            }
        }

        dnsp_error error{};
        create_attempted = true;
        const auto creation = client.create_zone(zone_name, error);
        created = creation.create.state == DNSP_STEP_SUCCEEDED;
        if (error.code != DNSP_OK) {
            print_step("create", creation.create);
            print_step("configure_updates", creation.configure_updates);
            check(error, "create_zone"); // The report was shown before throwing an exception.
        }
        std::cout << "Created NEW zone: " << zone_name << '\n';

        auto initial = Record::a("192.0.2.10", 300);
        client.add_record(zone_name, "host", initial);
        auto listed = client.list_records(zone_name, "host", DNSP_TYPE_A);
        auto selected = listed.at(0); // Not a borrowed pointer into listed.
        print_record(std::cout, selected);

        // Change TTL on the DC. selected/listed are old snapshots; refresh by reading.
        client.update_ttl(zone_name, "host", selected, 600);
        listed = client.list_records(zone_name, "host", DNSP_TYPE_A);
        selected = listed.at(0);

        auto replacement = Record::a("192.0.2.20", 600);
        client.update_record(zone_name, "host", selected, replacement);

        // Rename has two steps; it is not a transaction. Preserve both step results.
        const auto rename = client.rename_record(zone_name, "host", "renamed", replacement, error);
        if (error.code != DNSP_OK) {
            print_step("add_new", rename.add_new);
            print_step("delete_old", rename.delete_old);
            check(error, "rename_record");
        }
        client.delete_record(zone_name, "renamed", replacement);

        auto txt = Record::txt({"hello from C++17", "second part"});
        client.add_record(zone_name, "text", txt);
        client.delete_record(zone_name, "text", txt);

        // Delete the zone EXPLICITLY only after the entire demonstration succeeds.
        client.delete_zone(zone_name);
        created = false;
        std::cout << "CRUD complete; demonstration zone deleted\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        if (create_attempted) {
            std::cerr << "Stopped without retries or automatic DNS cleanup. Inspect zone "
                      << zone_name << " on the DC before deciding what to do next.\n";
            if (created) {
                std::cerr << "Zone creation was confirmed; the zone may still contain demo records.\n";
            }
        }
        return 1;
    }
    return 0;
}
