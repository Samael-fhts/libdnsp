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

// The C++ and Qt examples use the same fields with different owning containers.
template<class String, class AddressList>
struct BasicZoneProperties {
    uint32_t rpc_structure_version{};
    uint32_t directory_partition_flags{};

    struct {
        bool enabled{};
        uint32_t no_refresh_interval_hours{};
        uint32_t refresh_interval_hours{};
        uint32_t available_for_scavenge_time_hours{};
        AddressList scavenge_servers;
    } aging;

    struct {
        dnsp_zone_transfer_policy policy{};
        dnsp_zone_notify_policy notify_policy{};

        AddressList masters;
        AddressList secondaries;
        AddressList notify_servers;
        AddressList local_masters;
    } transfer;

    dnsp_zone_forwarding forwarding{};

    struct {
        std::optional<String> data_file;
        bool is_auto_created{};
        bool uses_wins{};
        bool uses_nbstat{};
    } storage;

    dnsp_zone_status status{};

    static BasicZoneProperties copy(const dnsp_zone_properties &view, String (*text)(const char *))
    {
        const auto addresses = [text](const dnsp_address_list &list) {
            AddressList result;
            for (size_t i = 0; i < list.count; ++i) {
                result.push_back(text(list.addresses[i]));
            }
            return result;
        };

        BasicZoneProperties result;
        result.rpc_structure_version = view.rpc_structure_version;
        result.directory_partition_flags = view.directory_partition_flags;

        result.aging.enabled = view.aging.enabled != 0;
        result.aging.no_refresh_interval_hours = view.aging.no_refresh_interval_hours;
        result.aging.refresh_interval_hours = view.aging.refresh_interval_hours;
        result.aging.available_for_scavenge_time_hours = view.aging.available_for_scavenge_time_hours;
        result.aging.scavenge_servers = addresses(view.aging.scavenge_servers);

        result.transfer.policy = view.transfer.policy;
        result.transfer.notify_policy = view.transfer.notify_policy;
        result.transfer.masters = addresses(view.transfer.masters);
        result.transfer.secondaries = addresses(view.transfer.secondaries);
        result.transfer.notify_servers = addresses(view.transfer.notify_servers);
        result.transfer.local_masters = addresses(view.transfer.local_masters);

        if (view.storage.data_file) {
            result.storage.data_file = text(view.storage.data_file);
        }
        result.storage.is_auto_created = view.storage.is_auto_created != 0;
        result.storage.uses_wins = view.storage.uses_wins != 0;
        result.storage.uses_nbstat = view.storage.uses_nbstat != 0;

        // These two C structures contain only scalar fields.
        result.forwarding = view.forwarding;
        result.status = view.status;
        return result;
    }
};

using ZoneProperties = BasicZoneProperties<std::string, std::vector<std::string>>;

inline ZoneProperties copy_zone_properties(const dnsp_zone_properties &view)
{
    return ZoneProperties::copy(view, [](const char *s) { return std::string(s); });
}



struct NodeInfo {
    std::string name; // Relative to the zone, not the enumerated parent.
    uint32_t record_count{};
    uint32_t child_count{};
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

    // The view borrows the same ZoneInfo response as info().
    const dnsp_zone_properties &properties_view() const &
    {
        dnsp_error error{};
        const auto *view = dnsp_zone_get_properties(handle_.get(), &error);
        check(error, "dnsp_zone_get_properties");
        return *view;
    }

    const dnsp_zone_properties &properties_view() const && = delete;

    ZoneProperties properties() const { return copy_zone_properties(properties_view()); }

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
        return {value.name ? value.name : "", value.record_count, value.child_count};
    }

private:
    friend class Client;
    explicit NodeList(dnsp_node_list *raw) : handle_(raw, &dnsp_node_list_free) {}

    std::unique_ptr<dnsp_node_list, decltype(&dnsp_node_list_free)> handle_;
};



// The observation belongs to the original list entry, not to the editable copy.
struct RecordSnapshot {
    Record value;
    dnsp_record_metadata metadata{};
};

class RecordList {
public:
    size_t size() const noexcept { return dnsp_record_list_count(handle_.get()); }

    Record at(size_t index) const { return copy_value(entry(index)); }

    RecordSnapshot snapshot_at(size_t index) const
    {
        const auto *raw = entry(index);
        dnsp_error error{};
        const auto *metadata = dnsp_record_get_metadata(raw, &error);
        check(error, "dnsp_record_get_metadata");
        return {copy_value(raw), *metadata};
    }

private:
    const dnsp_record *entry(size_t index) const
    {
        dnsp_error error{};
        const auto *raw = dnsp_record_list_get(handle_.get(), index, &error);
        check(error, "dnsp_record_list_get");
        return raw;
    }

    static Record copy_value(const dnsp_record *raw)
    {
        dnsp_error error{};
        dnsp_record_view value{};
        dnsp_record_get(raw, &value, &error);
        check(error, "dnsp_record_get");
        return Record(value);
    }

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
