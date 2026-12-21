/* SPDX-License-Identifier: GPL-3.0-or-later */
// Qt 5/6 + C++17: local node and record values, without RPC or a DC.
#include "qt_values.hpp"

#include <QCoreApplication>
#include <QTextStream>

namespace values = dnsp_example::qt;

static void compare_nodes(QTextStream &out)
{
    // Two child summaries from the same zone. Keep both names alive for the C views.
    const values::NodeInfo before{QStringLiteral("_ldap._tcp"), 1, 0};
    const values::NodeInfo after{QStringLiteral("_LDAP._TCP"), 2, 0};
    const auto old_name = values::utf8(before.name);
    const auto new_name = values::utf8(after.name);
    const dnsp_node_info a{old_name.c_str(), before.record_count, before.child_count};
    const dnsp_node_info b{new_name.c_str(), after.record_count, after.child_count};

    if (dnsp_name_equal(a.name, b.name) && !dnsp_node_info_equal(&a, &b)) {
        out << "Same node name, different counts: " << after.name << '\n';
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTextStream out(stdout);
    try {
        compare_nodes(out);

        const auto info = [] {
            auto address = values::address_record(QStringLiteral("192.0.2.10"), 600);
            return values::record_info(address);
        }(); // The RAII record is destroyed; the Qt value is fully independent.
        out << "Copied Qt value: type=" << info.type << " ttl=" << info.ttl_seconds
            << ' ' << info.data << '\n';

        // TXT need not be UTF-8. Preserve exact bytes, including an empty part.
        auto text = values::txt_record({QByteArray("one"), QByteArray::fromHex("fffe"), QByteArray()});
        const auto txt = values::record_info(text);
        out << txt.data << '\n';
        for (const auto &part : txt.txt_parts) {
            out << "TXT bytes (hex): " << part.toHex(' ') << '\n';
        }

        try {
            auto invalid = values::txt_record({QByteArray("a\0b", 3)});
            (void)invalid;
        } catch (const dnsp_example::Error &error) {
            if (error.detail().code != DNSP_ERROR_INVALID_ARGUMENT) {
                throw;
            }
            out << "Expected embedded-NUL error: " << error.what() << '\n';
        }
    } catch (const std::exception &error) {
        QTextStream(stderr) << error.what() << '\n';
        return 1;
    }
    return 0;
}
