/* SPDX-License-Identifier: GPL-3.0-or-later */
// Read-only: zones, properties, child nodes and the records of one owner.
#include "record_output.hpp"

#include <iostream>
#include <optional>
#include <utility>

using namespace dnsp_example;

static void print_snapshot(const RecordSnapshot &snapshot)
{
    print_record(std::cout, snapshot.value);
    std::cout << "  " << format_metadata(snapshot.metadata) << '\n';
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        std::cerr << "Usage: dnsp_cpp17_read_dns SERVER CCACHE ZONE OWNER\n"
                  << "OWNER: @, www, _ldap._tcp or an absolute in-zone name\n";
        return 2;
    }

    std::optional<RecordSnapshot> saved_record;
    ZoneInfo saved_zone;
    ZoneProperties properties;
    try {
        {
            Client client(argv[1], argv[2]); // An explicit ccache, not a password.
            const auto zones = client.list_zones();
            for (size_t i = 0; i < zones.size(); ++i) {
                const auto summary = zones.at(i); // Owns its std::string values.
                std::cout << "Zone: " << summary.name << '\n';
            }

            const auto zone = client.query_zone(argv[3]);
            saved_zone = zone.info(); // Not a borrowed C view.
            properties = zone.properties();
            std::cout << "Selected: " << saved_zone.name
                      << " AD-integrated=" << saved_zone.is_ds_integrated << '\n';

            const auto children = client.list_nodes(argv[3], argv[4]);
            for (size_t i = 0; i < children.size(); ++i) {
                const auto child = children.at(i);
                std::cout << "Child: " << child.name << " records=" << child.record_count
                          << " children=" << child.child_count << '\n';
            }

            const auto records = client.list_records(argv[3], argv[4]);
            std::cout << "Records at this owner: " << records.size() << '\n';
            for (size_t i = 0; i < records.size(); ++i) {
                auto snapshot = records.snapshot_at(i);
                print_snapshot(snapshot);
                if (i == 0) {
                    saved_record.emplace(std::move(snapshot));
                }
            }
        } // Lists, Zone and Client are released. The Kerberos cache is not destroyed.

        std::cout << "After client/list destruction, saved zone: " << saved_zone.name << '\n';
        std::cout << "  aging=" << properties.aging.enabled
                  << " refresh_hours=" << properties.aging.refresh_interval_hours
                  << " transfer_policy=" << properties.transfer.policy << '\n';
        for (const auto &address : properties.transfer.masters) {
            std::cout << "  master=" << address << '\n';
        }
        if (properties.storage.data_file) {
            std::cout << "  zone_file=" << *properties.storage.data_file << '\n';
        }

        if (saved_record) {
            print_snapshot(*saved_record);
        }
    } catch (const Error &error) {
        std::cerr << error.what() << " (source=" << error.detail().source
                  << ", native=" << error.detail().native_code << ")\n";
        return 1;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
