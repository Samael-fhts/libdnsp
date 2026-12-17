/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_EXAMPLE_QT_VALUES_HPP
#define LIBDNSP_EXAMPLE_QT_VALUES_HPP

// Qt value adapters built on the same RAII wrapper. No QObject resources or
// additional RPC calls: these structures can be copied between threads.
#include "dnsp_raii.hpp"

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

namespace dnsp_example::qt {

inline std::string utf8(const QString &text)
{
    const auto bytes = text.toUtf8();
    if (bytes.contains('\0')) {
        throw std::invalid_argument("Embedded NUL is not allowed in a C string argument");
    }
    return std::string(bytes.constData(), static_cast<size_t>(bytes.size()));
}

inline QString string(const char *text)
{
    return text ? QString::fromUtf8(text) : QString();
}

struct ZoneInfo {
    QString name;
    dnsp_zone_type type{};
    dnsp_zone_scope scope{};
    dnsp_zone_update_mode update_mode{};

    std::optional<QString> directory_partition;
    std::optional<QString> directory_dn;

    bool is_reverse{};
    bool is_ds_integrated{};
    bool is_read_only{};
    bool is_paused{};
    bool is_shutdown{};
};

inline ZoneInfo zone_info(const dnsp_example::ZoneInfo &source)
{
    ZoneInfo result;
    result.name = QString::fromStdString(source.name);
    result.type = source.type;
    result.scope = source.scope;
    result.update_mode = source.update_mode;
    if (source.directory_partition) {
        result.directory_partition = QString::fromStdString(*source.directory_partition);
    }
    if (source.directory_dn) {
        result.directory_dn = QString::fromStdString(*source.directory_dn);
    }
    result.is_reverse = source.is_reverse;
    result.is_ds_integrated = source.is_ds_integrated;
    result.is_read_only = source.is_read_only;
    result.is_paused = source.is_paused;
    result.is_shutdown = source.is_shutdown;
    return result;
}

using ZoneProperties = BasicZoneProperties<QString, QStringList>;

inline ZoneProperties zone_properties(const dnsp_zone_properties &view)
{
    return ZoneProperties::copy(view, string);
}



struct NodeInfo {
    QString name;
    quint32 record_count{};
    quint32 child_count{};
};

inline NodeInfo node_info(const dnsp_example::NodeInfo &source)
{
    return {QString::fromStdString(source.name), source.record_count, source.child_count};
}



struct RecordInfo {
    dnsp_record_type type{};
    quint32 ttl_seconds{};
    QString data;                 // Presentation for a table or UI.
    QList<QByteArray> txt_parts;   // Exact TXT bytes; not necessarily UTF-8.

    dnsp_record_metadata metadata{}; // Unavailable for local records.
};

inline RecordInfo record_info(const Record &record)
{
    const auto value = record.view();
    RecordInfo result;
    result.type = value.type;
    result.ttl_seconds = value.ttl_seconds;

    switch (value.type) {
    case DNSP_TYPE_A:
        result.data = string(value.data.a.address);
        break;
    case DNSP_TYPE_AAAA:
        result.data = string(value.data.aaaa.address);
        break;
    case DNSP_TYPE_CNAME:
        result.data = string(value.data.cname.target);
        break;
    case DNSP_TYPE_PTR:
        result.data = string(value.data.ptr.target);
        break;
    case DNSP_TYPE_NS:
        result.data = string(value.data.ns.target);
        break;
    case DNSP_TYPE_MX:
        result.data = QStringLiteral("%1 %2")
            .arg(value.data.mx.preference).arg(string(value.data.mx.exchange));
        break;
    case DNSP_TYPE_SRV:
        result.data = QStringLiteral("%1 %2 %3 %4")
            .arg(value.data.srv.priority).arg(value.data.srv.weight)
            .arg(value.data.srv.port).arg(string(value.data.srv.target));
        break;
    case DNSP_TYPE_TXT:
        for (size_t i = 0; i < value.data.txt.count; ++i) {
            const auto &part = value.data.txt.strings[i];
            result.txt_parts.append(QByteArray(part.data, static_cast<int>(part.length)));
        }
        result.data = QStringLiteral("TXT: %1 parts").arg(static_cast<qulonglong>(value.data.txt.count));
        break;
    case DNSP_TYPE_SOA:
        result.data = QStringLiteral("%1 %2 %3 %4 %5 %6 %7")
            .arg(string(value.data.soa.primary_server)).arg(string(value.data.soa.administrator))
            .arg(value.data.soa.serial).arg(value.data.soa.refresh_seconds)
            .arg(value.data.soa.retry_seconds).arg(value.data.soa.expire_seconds)
            .arg(value.data.soa.minimum_ttl_seconds);
        break;
    default:
        throw std::runtime_error("Unsupported record type in Qt presentation");
    }

    return result; // Owned QString/QByteArray values only; no borrowed pointers.
}

inline RecordInfo record_info(const RecordSnapshot &snapshot)
{
    auto result = record_info(snapshot.value);
    result.metadata = snapshot.metadata;
    return result;
}

// Examples of converting Qt values back into RAII records.
inline Record address_record(const QString &address, quint32 ttl_seconds = 300)
{
    return Record::a(utf8(address), ttl_seconds);
}

inline Record txt_record(const QList<QByteArray> &parts, quint32 ttl_seconds = 300)
{
    std::vector<std::string> strings;
    strings.reserve(static_cast<size_t>(parts.size()));
    for (const auto &part : parts) {
        // Explicit length preserves embedded NULs for the library to reject,
        // rather than silently truncating TXT. No UTF-8 conversion occurs here.
        strings.emplace_back(part.constData(), static_cast<size_t>(part.size()));
    }
    return Record::txt(strings, ttl_seconds);
}

} // namespace dnsp_example::qt

#endif /* LIBDNSP_EXAMPLE_QT_VALUES_HPP */
