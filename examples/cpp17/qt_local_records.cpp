/* SPDX-License-Identifier: GPL-3.0-or-later */
// Qt 5/6 + C++17: local records/conversions only, without RPC or a DC.
#include "qt_values.hpp"

#include <QCoreApplication>
#include <QTextStream>

namespace values = dnsp_example::qt;

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    QTextStream out(stdout);
    try {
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
