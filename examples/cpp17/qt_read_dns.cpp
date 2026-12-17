/* SPDX-License-Identifier: GPL-3.0-or-later */
// Qt 5/6 + C++17: read-only RPC in a worker; independent values in the main thread.
#include "qt_values.hpp"
#include "record_output.hpp"

#include <QCoreApplication>
#include <QFutureWatcher>
#include <QTextStream>
#include <QtConcurrent/QtConcurrentRun>

namespace demo = dnsp_example;
namespace values = dnsp_example::qt;

struct ReadResult {
    QList<values::ZoneInfo> zones;
    std::optional<values::ZoneInfo> selected_zone;
    values::ZoneProperties properties;

    QList<values::NodeInfo> children;
    QList<values::RecordInfo> records;

    QString error_message;
    dnsp_error error{}; // A copyable structure with no pointers.
};

// This entire function runs in the worker. Client never crosses thread boundaries.
static ReadResult read_in_worker(const QString &server, const QString &ccache,
                                const QString &zone_name, const QString &owner_name)
{
    ReadResult result;
    try {
        demo::Client client(values::utf8(server), values::utf8(ccache));

        const auto zones = client.list_zones();
        for (size_t i = 0; i < zones.size(); ++i) {
            result.zones.append(values::zone_info(zones.at(i)));
        }

        const auto zone = client.query_zone(values::utf8(zone_name));
        result.selected_zone = values::zone_info(zone.info());
        result.properties = values::zone_properties(zone.properties_view());

        const auto children = client.list_nodes(values::utf8(zone_name), values::utf8(owner_name));
        for (size_t i = 0; i < children.size(); ++i) {
            result.children.append(values::node_info(children.at(i)));
        }

        const auto records = client.list_records(values::utf8(zone_name), values::utf8(owner_name));
        for (size_t i = 0; i < records.size(); ++i) {
            result.records.append(values::record_info(records.snapshot_at(i)));
        }
    } catch (const demo::Error &error) {
        result.error = error.detail();
        result.error_message = QString::fromUtf8(error.what());
    } catch (const std::exception &error) {
        result.error.code = DNSP_ERROR_INTERNAL;
        result.error_message = QString::fromUtf8(error.what());
    }
    // Only independent values cross the thread boundary.
    return result;
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() != 5) {
        QTextStream(stderr) << "Usage: dnsp_qt_read_dns SERVER CCACHE ZONE OWNER\n";
        return 2;
    }

    QFutureWatcher<ReadResult> watcher;
    QObject::connect(&watcher, &QFutureWatcher<ReadResult>::finished, &app, [&] {
        // This callback runs in the main thread; UI updates belong here.
        const auto result = watcher.result();
        if (result.error.code != DNSP_OK) {
            QTextStream(stderr) << result.error_message << " (source=" << result.error.source
                                << ", native=" << result.error.native_code << ")\n";
            app.exit(1); // Do not report a partially filled ReadResult as full success.
            return;
        }

        QTextStream out(stdout);
        for (const auto &zone : result.zones) {
            out << "Zone: " << zone.name << '\n';
        }
        out << "Selected: " << result.selected_zone->name << '\n';
        const auto &properties = result.properties;
        out << "  aging=" << properties.aging.enabled
            << " refresh_hours=" << properties.aging.refresh_interval_hours
            << " transfer_policy=" << properties.transfer.policy << '\n';
        for (const auto &address : properties.transfer.masters) {
            out << "  master=" << address << '\n';
        }
        if (properties.storage.data_file) {
            out << "  zone_file=" << *properties.storage.data_file << '\n';
        }

        for (const auto &child : result.children) {
            out << "Child: " << child.name << " records=" << child.record_count
                << " children=" << child.child_count << '\n';
        }
        for (const auto &record : result.records) {
            out << "type=" << record.type << " ttl=" << record.ttl_seconds << ' ' << record.data << '\n';
            out << "  " << QString::fromStdString(demo::format_metadata(record.metadata)) << '\n';
            for (const auto &part : record.txt_parts) {
                out << "  TXT bytes (hex): " << part.toHex(' ') << '\n';
            }
        }
        app.exit(0);
    });

    // Copy input strings into the task; do not capture fields/widgets by reference.
    watcher.setFuture(QtConcurrent::run([server = args[1], ccache = args[2],
                                        zone = args[3], owner = args[4]] {
        return read_in_worker(server, ccache, zone, owner);
    }));

    return app.exec(); // The event loop remains responsive; no RPC runs here.
}
