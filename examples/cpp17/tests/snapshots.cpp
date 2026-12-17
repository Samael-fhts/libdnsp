/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "record_output.hpp"
#ifdef QT_CORE_LIB
#include "qt_values.hpp"
#endif

#include <iostream>

using namespace dnsp_example;

static void require(bool condition, const char *message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

static void zone_properties()
{
    ZoneProperties saved;
#ifdef QT_CORE_LIB
    qt::ZoneProperties ui;
#endif
    {
        char ipv4[] = "192.0.2.1";
        char ipv6[] = "2001:db8::2";
        const char *addresses[] = {ipv4, ipv6};
        char file[] = "example.org.dns";

        dnsp_zone_properties view{};
        view.aging.scavenge_servers = {1, addresses};
        view.transfer.masters = {2, addresses};
        view.transfer.notify_servers = {1, addresses + 1};
        view.storage.data_file = file;
        saved = copy_zone_properties(view);
#ifdef QT_CORE_LIB
        ui = qt::zone_properties(view);
#endif
        ipv4[0] = ipv6[0] = file[0] = 'x';
    }

    require(saved.transfer.masters == std::vector<std::string>{"192.0.2.1", "2001:db8::2"},
            "Master addresses changed or lost their order");
    require(saved.aging.scavenge_servers.at(0) == "192.0.2.1" &&
            saved.transfer.notify_servers.at(0) == "2001:db8::2" && saved.transfer.secondaries.empty(),
            "Mixed up address lists");
    require(saved.storage.data_file == "example.org.dns" && !copy_zone_properties({}).storage.data_file,
            "Lost the distinction between a zone file and no file");
#ifdef QT_CORE_LIB
    require(ui.transfer.masters == QStringList{QStringLiteral("192.0.2.1"), QStringLiteral("2001:db8::2")} &&
            ui.storage.data_file == QStringLiteral("example.org.dns"), "Qt values depend on zone storage");
#endif
}

static void record_metadata()
{
    const auto flags = DNSP_RECORD_FLAG_AUTH_ZONE_ROOT | DNSP_RECORD_RANK_ZONE;
    const dnsp_record_metadata observed{1, flags, 0};
    require(format_metadata({}).find("static") == std::string::npos,
            "Unavailable metadata reported as a static record");
    require(format_metadata(observed).find("static") != std::string::npos,
            "Missing static record marker");
    require(format_metadata({1, flags, 12345}).find("12345 hours") != std::string::npos,
            "Aging timestamp lost or converted to an incorrect unit");

#ifdef QT_CORE_LIB
    const auto ui = qt::record_info(RecordSnapshot{Record::txt({"first", ""}), observed});
    require(ui.metadata.available && ui.metadata.flags == flags && ui.metadata.timestamp == 0,
            "Qt record lost the original metadata");
    require(ui.txt_parts == QList<QByteArray>{QByteArray("first"), QByteArray()}, "Lost TXT boundaries");
    require(!qt::record_info(Record::a("192.0.2.1")).metadata.available,
            "Local record acquired server metadata");
#endif
}

int main()
{
    try {
        zone_properties();
        record_metadata();
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
