/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_EXAMPLE_RECORD_OUTPUT_HPP
#define LIBDNSP_EXAMPLE_RECORD_OUTPUT_HPP

#include "dnsp_raii.hpp"
#include <ostream>
#include <sstream>

namespace dnsp_example {

inline std::string format_metadata(const dnsp_record_metadata &metadata)
{
    if (!metadata.available) {
        return "metadata unavailable";
    }

    std::ostringstream out;
    out << "flags=0x" << std::hex << metadata.flags
        << " rank=0x" << (metadata.flags & DNSP_RECORD_RANK_MASK) << std::dec;
    if (metadata.timestamp == 0) {
        out << " static";
    } else {
        out << " timestamp=" << metadata.timestamp << " hours since 1601-01-01 UTC";
    }
    return out.str();
}

inline void print_record(std::ostream &out, const Record &record)
{
    // Keep record alive for the entire lifetime of the borrowed value.
    const auto value = record.view();
    out << "type=" << value.type << " ttl=" << value.ttl_seconds << " data=";
    switch (value.type) {
    case DNSP_TYPE_A:
        out << value.data.a.address;
        break;
    case DNSP_TYPE_AAAA:
        out << value.data.aaaa.address;
        break;
    case DNSP_TYPE_CNAME:
        out << value.data.cname.target;
        break;
    case DNSP_TYPE_PTR:
        out << value.data.ptr.target;
        break;
    case DNSP_TYPE_NS:
        out << value.data.ns.target;
        break;
    case DNSP_TYPE_MX:
        out << value.data.mx.preference << ' ' << value.data.mx.exchange;
        break;
    case DNSP_TYPE_SRV:
        out << value.data.srv.priority << ' ' << value.data.srv.weight << ' '
            << value.data.srv.port << ' ' << value.data.srv.target;
        break;
    case DNSP_TYPE_TXT:
        for (size_t i = 0; i < value.data.txt.count; ++i) {
            const auto &part = value.data.txt.strings[i];
            out << '[';
            // TXT contains length-delimited bytes, not a NUL-terminated string.
            out.write(part.data, static_cast<std::streamsize>(part.length));
            out << ']';
        }
        break;
    case DNSP_TYPE_SOA:
        out << value.data.soa.primary_server << ' ' << value.data.soa.administrator
            << ' ' << value.data.soa.serial << ' ' << value.data.soa.refresh_seconds
            << ' ' << value.data.soa.retry_seconds << ' ' << value.data.soa.expire_seconds
            << ' ' << value.data.soa.minimum_ttl_seconds;
        break;
    default:
        out << "unsupported";
        break;
    }
    out << '\n';
}

} // namespace dnsp_example

#endif /* LIBDNSP_EXAMPLE_RECORD_OUTPUT_HPP */
