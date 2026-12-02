/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LIBDNSP_EXAMPLE_RAII_HPP
#define LIBDNSP_EXAMPLE_RAII_HPP

// Educational wrapper, NOT an installed or stable libdnsp C++ API.
// Destructors release only memory/connections. They do not delete DNS data.
#include <libdnsp/dnsp.h>

#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace dnsp_example {

class Error : public std::runtime_error {
public:
    Error(const char *operation, const dnsp_error &error)
        : std::runtime_error(std::string(operation) + ": " +
              dnsp_status_name(error.code) + ": " + error.message), detail_(error)
    {
    }

    const dnsp_error &detail() const noexcept { return detail_; }

private:
    dnsp_error detail_;
};

inline void check(const dnsp_error &error, const char *operation)
{
    if (error.code != DNSP_OK) {
        throw Error(operation, error);
    }
}



// Standalone local record: owns a copy of RDATA, NOT a record on the DC.
// unique_ptr prevents copying; moving transfers ownership.
class Record {
public:
    explicit Record(const dnsp_record_view &value)
    {
        dnsp_error error{};
        handle_.reset(dnsp_record_create(&value, &error));
        check(error, "dnsp_record_create");
    }

    // A/AAAA: a numeric IP address, not a DNS name. TTL is in seconds.
    static Record a(const std::string &ip, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_A;
        value.ttl_seconds = ttl;
        value.data.a.address = ip.c_str();
        return Record(value);
    }

    static Record aaaa(const std::string &ip, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_AAAA;
        value.ttl_seconds = ttl;
        value.data.aaaa.address = ip.c_str();
        return Record(value);
    }

    static Record cname(const std::string &target, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_CNAME;
        value.ttl_seconds = ttl;
        value.data.cname.target = target.c_str();
        return Record(value);
    }

    static Record ptr(const std::string &target, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_PTR;
        value.ttl_seconds = ttl;
        value.data.ptr.target = target.c_str();
        return Record(value);
    }

    static Record mx(uint16_t preference, const std::string &exchange, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_MX;
        value.ttl_seconds = ttl;
        value.data.mx = {preference, exchange.c_str()};
        return Record(value);
    }

    static Record srv(uint16_t priority, uint16_t weight, uint16_t port,
                      const std::string &target, uint32_t ttl = 300)
    {
        dnsp_record_view value{};
        value.type = DNSP_TYPE_SRV;
        value.ttl_seconds = ttl;
        value.data.srv = {priority, weight, port, target.c_str()};
        return Record(value);
    }

    // A vector of parts of ONE TXT record, not multiple TXT records.
    // Data need not be NUL-terminated, but the library rejects embedded NULs.
    static Record txt(const std::vector<std::string> &strings, uint32_t ttl = 300)
    {
        std::vector<dnsp_txt_string> parts;
        parts.reserve(strings.size());
        for (const auto &text : strings) {
            parts.push_back({text.data(), text.size()});
        }

        dnsp_record_view value{};
        value.type = DNSP_TYPE_TXT;
        value.ttl_seconds = ttl;
        value.data.txt = {parts.size(), parts.data()};
        return Record(value); // Deep-copy before strings/parts are destroyed.
    }

    // Explicit deep copy, unlike copying dnsp_record_view.
    Record clone() const { return Record(view()); }

    // Local change only. Nothing is sent to the server.
    void set(const dnsp_record_view &value)
    {
        dnsp_error error{};
        dnsp_record_set(handle_.get(), &value, &error);
        check(error, "dnsp_record_set");
    }

    // The structure is copied, but its pointers borrow storage from THIS Record.
    // They remain valid until it is destroyed or set() succeeds.
    dnsp_record_view view() const &
    {
        dnsp_error error{};
        dnsp_record_view value{};
        dnsp_record_get(handle_.get(), &value, &error);
        check(error, "dnsp_record_get");
        return value;
    }

    // Reject views of temporary Records that would be destroyed immediately.
    dnsp_record_view view() const && = delete;

    // For C API interoperability: a borrowed const pointer, not ownership.
    const dnsp_record *native_handle() const & noexcept { return handle_.get(); }
    const dnsp_record *native_handle() const && = delete;

private:
    std::unique_ptr<dnsp_record, decltype(&dnsp_record_free)>
        handle_{nullptr, &dnsp_record_free};
};



// Unlike C views, these small C++ value descriptions own their strings.
struct ZoneInfo {
    std::string name;
    dnsp_zone_type type{};
    dnsp_zone_scope scope{};
    dnsp_zone_update_mode update_mode{};

    std::optional<std::string> directory_partition;
    std::optional<std::string> directory_dn;

    bool is_reverse{};
    bool is_ds_integrated{};
    bool is_read_only{};
    bool is_paused{};
    bool is_shutdown{};
};

inline ZoneInfo copy_zone_info(const dnsp_zone_info &view)
{
    ZoneInfo info;
    info.name = view.name ? view.name : "";
    info.type = view.type;
    info.scope = view.scope;
    info.update_mode = view.update_mode;
    if (view.directory_partition) {
        info.directory_partition = view.directory_partition;
    }
    if (view.directory_dn) {
        info.directory_dn = view.directory_dn;
    }
    info.is_reverse = view.is_reverse != 0;
    info.is_ds_integrated = view.is_ds_integrated != 0;
    info.is_read_only = view.is_read_only != 0;
    info.is_paused = view.is_paused != 0;
    info.is_shutdown = view.is_shutdown != 0;
    return info;
}



struct NodeInfo {
    std::string name; // Relative to the zone, not the enumerated parent.
    bool has_records{};
    bool has_children{};
};



// Zone is a property snapshot, NOT an object that creates/deletes server zones.
class Zone {
public:
    ZoneInfo info() const
    {
        dnsp_error error{};
        const auto value = dnsp_zone_get_info(handle_.get(), &error);
        check(error, "dnsp_zone_get_info");
        return copy_zone_info(value);
    }

private:
    friend class Client;
    explicit Zone(dnsp_zone *raw) : handle_(raw, &dnsp_zone_free) {}

    std::unique_ptr<dnsp_zone, decltype(&dnsp_zone_free)> handle_;
};

class ZoneList {
public:
    size_t size() const noexcept { return dnsp_zone_list_count(handle_.get()); }

    ZoneInfo at(size_t index) const
    {
        dnsp_error error{};
        const auto value = dnsp_zone_list_get(handle_.get(), index, &error);
        check(error, "dnsp_zone_list_get");
        return copy_zone_info(value);
    }

private:
    friend class Client;
    explicit ZoneList(dnsp_zone_list *raw) : handle_(raw, &dnsp_zone_list_free) {}

    std::unique_ptr<dnsp_zone_list, decltype(&dnsp_zone_list_free)> handle_;
};



class NodeList {
public:
    size_t size() const noexcept { return dnsp_node_list_count(handle_.get()); }

    NodeInfo at(size_t index) const
    {
        dnsp_error error{};
        const auto value = dnsp_node_list_get(handle_.get(), index, &error);
        check(error, "dnsp_node_list_get");
        return {value.name ? value.name : "", value.has_records != 0, value.has_children != 0};
    }

private:
    friend class Client;
    explicit NodeList(dnsp_node_list *raw) : handle_(raw, &dnsp_node_list_free) {}

    std::unique_ptr<dnsp_node_list, decltype(&dnsp_node_list_free)> handle_;
};



class RecordList {
public:
    size_t size() const noexcept { return dnsp_record_list_count(handle_.get()); }

    // The C API list_get returns a borrowed pointer. Here we deliberately return
    // an independent DEEP COPY so the Record can outlive the list.
    // This allocates memory; account for that cost when handling large lists.
    Record at(size_t index) const
    {
        dnsp_error error{};
        const auto *raw = dnsp_record_list_get(handle_.get(), index, &error);
        check(error, "dnsp_record_list_get");

        dnsp_record_view value{};
        dnsp_record_get(raw, &value, &error);
        check(error, "dnsp_record_get");
        return Record(value);
    }

private:
    friend class Client;
    explicit RecordList(dnsp_record_list *raw) : handle_(raw, &dnsp_record_list_free) {}

    std::unique_ptr<dnsp_record_list, decltype(&dnsp_record_list_free)> handle_;
};



class Client {
public:
    Client(const std::string &server, const std::string &ccache)
    {
        dnsp_client_options options{};
        options.server = server.c_str();
        options.auth_type = DNSP_AUTH_KERBEROS;
        options.auth.kerberos.ccache_name = ccache.c_str();
        open(options);
    }

    // For example, to select NTLM explicitly or use custom timeouts.
    explicit Client(const dnsp_client_options &options) { open(options); }

    // Create/use/destroy a client in ONE thread. Disabling moves helps prevent
    // accidentally transferring an open connection to another worker.
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;
    Client(Client &&) = delete;
    Client &operator=(Client &&) = delete;

    ZoneList list_zones()
    {
        dnsp_error error{};
        ZoneList result(dnsp_zones_list(handle_.get(), &error));
        check(error, "dnsp_zones_list");
        return result;
    }

    Zone query_zone(const std::string &zone)
    {
        dnsp_error error{};
        Zone result(dnsp_zone_query(handle_.get(), zone.c_str(), &error));
        check(error, "dnsp_zone_query");
        return result;
    }

    NodeList list_nodes(const std::string &zone, const std::string &parent = "@")
    {
        dnsp_error error{};
        NodeList result(dnsp_nodes_list(handle_.get(), zone.c_str(), parent.c_str(), &error));
        check(error, "dnsp_nodes_list");
        return result;
    }

    RecordList list_records(const std::string &zone, const std::string &owner,
                            dnsp_record_type type = DNSP_TYPE_ALL)
    {
        dnsp_error error{};
        RecordList result(dnsp_records_list(handle_.get(), zone.c_str(), owner.c_str(), type, &error));
        check(error, "dnsp_records_list");
        return result;
    }

    void add_record(const std::string &zone, const std::string &owner, const Record &record)
    {
        dnsp_error error{};
        dnsp_record_add(handle_.get(), zone.c_str(), owner.c_str(), record.native_handle(), &error);
        check(error, "dnsp_record_add");
    }

    void update_record(const std::string &zone, const std::string &owner,
                       const Record &old_record, const Record &new_record)
    {
        dnsp_error error{};
        dnsp_record_update(handle_.get(), zone.c_str(), owner.c_str(),
                           old_record.native_handle(), new_record.native_handle(), &error);
        check(error, "dnsp_record_update");
    }

    void update_ttl(const std::string &zone, const std::string &owner,
                    const Record &record, uint32_t ttl_seconds)
    {
        dnsp_error error{};
        dnsp_record_update_ttl(handle_.get(), zone.c_str(), owner.c_str(),
                               record.native_handle(), ttl_seconds, &error);
        check(error, "dnsp_record_update_ttl");
    }

    void delete_record(const std::string &zone, const std::string &owner, const Record &record)
    {
        dnsp_error error{};
        dnsp_record_delete(handle_.get(), zone.c_str(), owner.c_str(), record.native_handle(), &error);
        check(error, "dnsp_record_delete");
    }

    void delete_zone(const std::string &zone)
    {
        dnsp_error error{};
        dnsp_zone_delete(handle_.get(), zone.c_str(), &error);
        check(error, "dnsp_zone_delete");
    }

    // Do not turn compound outcomes into ordinary exceptions: callers receive
    // BOTH step results and the overall error, including partial success.
    dnsp_zone_create_result create_zone(const std::string &name, dnsp_error &error,
        dnsp_zone_scope scope = DNSP_ZONE_SCOPE_DOMAIN,
        dnsp_zone_update_mode updates = DNSP_ZONE_UPDATES_SECURE)
    {
        const dnsp_zone_create_options options{name.c_str(), scope, updates};
        return dnsp_zone_create(handle_.get(), &options, &error);
    }

    dnsp_record_rename_result rename_record(const std::string &zone,
        const std::string &old_owner, const std::string &new_owner,
        const Record &record, dnsp_error &error)
    {
        const dnsp_record_rename_request request{
            zone.c_str(), old_owner.c_str(), new_owner.c_str(), record.native_handle()};
        return dnsp_record_rename(handle_.get(), &request, &error);
    }

    dnsp_address_ptr_result create_address_ptr(const std::string &zone,
        const std::string &owner, const Record &address, dnsp_error &error,
        const std::optional<std::string> &reverse_zone = std::nullopt)
    {
        const dnsp_address_ptr_request request{zone.c_str(), owner.c_str(),
            address.native_handle(), reverse_zone ? reverse_zone->c_str() : nullptr};
        return dnsp_address_ptr_create(handle_.get(), &request, &error);
    }

private:
    void open(const dnsp_client_options &options)
    {
        dnsp_error error{};
        handle_.reset(dnsp_client_open(&options, &error));
        check(error, "dnsp_client_open");
    }

    std::unique_ptr<dnsp_client, decltype(&dnsp_client_close)>
        handle_{nullptr, &dnsp_client_close};
};

} // namespace dnsp_example

#endif /* LIBDNSP_EXAMPLE_RAII_HPP */
