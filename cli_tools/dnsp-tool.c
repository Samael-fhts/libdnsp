/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <libdnsp/dnsp.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum command_id {
    COMMAND_ZONES, COMMAND_ZONE_INFO, COMMAND_ZONE_CREATE, COMMAND_ZONE_DELETE,
    COMMAND_NODES, COMMAND_RECORDS, COMMAND_RECORD_ADD, COMMAND_RECORD_UPDATE,
    COMMAND_RECORD_DELETE, COMMAND_RECORD_TTL
};

struct command {
    const char *name;
    enum command_id id;
    bool writes;
    int minimum_args;
    int maximum_args; /* -1 means variable-length record descriptions. */
};

static const struct command commands[] = {
    {"zones", COMMAND_ZONES, false, 0, 0},
    {"zone-info", COMMAND_ZONE_INFO, false, 1, 1},
    {"zone-create", COMMAND_ZONE_CREATE, true, 1, 3},
    {"zone-delete", COMMAND_ZONE_DELETE, true, 1, 1},
    {"nodes", COMMAND_NODES, false, 2, 2},
    {"records", COMMAND_RECORDS, false, 2, 3},
    {"record-add", COMMAND_RECORD_ADD, true, 5, -1},
    {"record-update", COMMAND_RECORD_UPDATE, true, 8, -1},
    {"record-delete", COMMAND_RECORD_DELETE, true, 5, -1},
    {"record-ttl", COMMAND_RECORD_TTL, true, 6, -1}
};

struct options {
    dnsp_client_options connection;
    bool allow_write;
};

struct operation {
    const struct command *command;
    const char *zone;
    const char *owner;
    dnsp_zone_create_options zone_options;

    dnsp_record_type filter;
    dnsp_record *first;
    dnsp_record *second;
    uint32_t ttl_seconds;
};



static void usage(void)
{
    puts("Usage: dnsp-tool --server DC --ccache CACHE [OPTIONS] COMMAND [ARGS]\n"
         "\n"
         "Options (before COMMAND):\n"
         "  --write                       Permit a server-changing command\n"
         "  --connect-timeout-ms NUMBER    Connection timeout; 0 uses library default\n"
         "  --request-timeout-ms NUMBER    Per-RPC timeout; 0 uses library default\n"
         "  --help                        Show this help without opening a connection\n"
         "\n"
         "Read commands:\n"
         "  zones\n"
         "  zone-info ZONE\n"
         "  nodes ZONE PARENT\n"
         "  records ZONE OWNER [TYPE]      TYPE defaults to ALL; not recursive\n"
         "\n"
         "Write commands (require --write):\n"
         "  zone-create ZONE [domain|forest [secure|disabled|unsecure]]\n"
         "  zone-delete ZONE               Deletes the zone and all its DNS data\n"
         "  record-add ZONE OWNER RECORD\n"
         "  record-update ZONE OWNER OLD_RECORD NEW_RECORD\n"
         "  record-delete ZONE OWNER RECORD\n"
         "  record-ttl ZONE OWNER NEW_TTL RECORD\n"
         "\n"
         "A RECORD description is TYPE TTL DATA, with these DATA fields:\n"
         "  A/AAAA      ADDRESS\n"
         "  CNAME/PTR   TARGET\n"
         "  MX          PREFERENCE EXCHANGE\n"
         "  SRV         PRIORITY WEIGHT PORT TARGET\n"
         "  TXT         COUNT STRING...    Exactly COUNT shell arguments (1..255)\n"
         "NS and SOA are readable but cannot be written. TTL is in seconds.\n"
         "Each old/new record has its own TYPE and TTL; no separator is needed.\n"
         "\n"
         "CACHE is an explicit Kerberos cache name, e.g. FILE:/path/to/test-ccache.\n"
         "The tool does not run kinit/kdestroy or select the default cache.\n"
         "There is no write retry, rollback, or interactive delete confirmation.\n"
         "Use a dedicated test DC and zones owned by your test.\n"
         "Exit status: 0 success, 1 library/I/O failure, 2 invalid command/input.");
}

static bool invalid(const char *message)
{
    fprintf(stderr, "%s; see --help\n", message);
    return false;
}

static void print_error(const char *label, const dnsp_error *error)
{
    fprintf(stderr, "%s: %s (source=%" PRIu32 ", native=0x%08" PRIx32 "): %s\n",
            label, dnsp_status_name(error->code), error->source,
            error->native_code, error->message);

    if (error->code == DNSP_ERROR_OUTCOME_UNKNOWN) {
        fputs("A write may have reached the server. Read back DNS state before retrying.\n", stderr);
    } else if (error->code == DNSP_ERROR_PARTIAL_SUCCESS) {
        fputs("Some steps succeeded. No rollback was performed; inspect server state.\n", stderr);
    }
}

static bool number(const char *text, uint32_t maximum, uint32_t *value)
{
    char *end;
    uintmax_t parsed;

    if (*text < '0' || *text > '9') {
        return invalid("Expected an unsigned decimal number");
    }

    errno = 0;
    parsed = strtoumax(text, &end, 10);
    if (errno == ERANGE || *end != '\0' || parsed > maximum) {
        return invalid("Decimal number is invalid or out of range");
    }

    *value = (uint32_t)parsed;
    return true;
}

/* Return the command's index, -1 for help, or zero for an option error. */
static int parse_options(int argc, char **argv, struct options *options)
{
    int index = 1;

    options->connection.auth_type = DNSP_AUTH_KERBEROS;
    while (index < argc && argv[index][0] == '-') {
        const char *option = argv[index++];
        if (strcmp(option, "--help") == 0) {
            return -1;
        }
        if (strcmp(option, "--write") == 0) {
            options->allow_write = true;
            continue;
        }
        if (strcmp(option, "--server") != 0 && strcmp(option, "--ccache") != 0 &&
            strcmp(option, "--connect-timeout-ms") != 0 &&
            strcmp(option, "--request-timeout-ms") != 0) {
            invalid("Unknown option (options must precede the command)");
            return 0;
        }
        if (index == argc || argv[index][0] == '\0' || argv[index][0] == '-') {
            invalid("Option requires a nonempty value");
            return 0;
        }

        const char *value = argv[index++];
        if (strcmp(option, "--server") == 0) {
            options->connection.server = value;
        } else if (strcmp(option, "--ccache") == 0) {
            options->connection.auth.kerberos.ccache_name = value;
        } else {
            uint32_t timeout;
            if (!number(value, UINT32_MAX, &timeout)) {
                return 0;
            }
            if (strcmp(option, "--connect-timeout-ms") == 0) {
                options->connection.connect_timeout_ms = timeout;
            } else {
                options->connection.request_timeout_ms = timeout;
            }
        }
    }

    return index;
}



static const struct {
    const char *name;
    dnsp_record_type type;
} record_types[] = {
    {"ALL", DNSP_TYPE_ALL}, {"A", DNSP_TYPE_A}, {"AAAA", DNSP_TYPE_AAAA},
    {"CNAME", DNSP_TYPE_CNAME}, {"PTR", DNSP_TYPE_PTR}, {"MX", DNSP_TYPE_MX},
    {"SRV", DNSP_TYPE_SRV}, {"TXT", DNSP_TYPE_TXT}, {"NS", DNSP_TYPE_NS},
    {"SOA", DNSP_TYPE_SOA}
};

static bool same_type_name(const char *left, const char *right)
{
    while (*left != '\0' && *right != '\0') {
        if (toupper((unsigned char)*left++) != toupper((unsigned char)*right++)) {
            return false;
        }
    }

    return *left == *right;
}

static bool record_type(const char *text, dnsp_record_type *type)
{
    for (size_t i = 0; i < sizeof(record_types) / sizeof(record_types[0]); ++i) {
        if (same_type_name(text, record_types[i].name)) {
            *type = record_types[i].type;
            return true;
        }
    }

    return invalid("Unsupported record type");
}

static const char *record_type_name(dnsp_record_type type)
{
    for (size_t i = 0; i < sizeof(record_types) / sizeof(record_types[0]); ++i) {
        if (type == record_types[i].type) {
            return record_types[i].name;
        }
    }

    return "UNKNOWN";
}

/* Consume exactly one TYPE TTL DATA description. A TXT count keeps old/new
 * descriptions unambiguous even if a TXT part looks like an option or type.
 * dnsp_record_create() validates and copies all borrowed argument storage.
 */
static bool parse_record(int argc, char **argv, dnsp_record **record,
                         int *consumed, dnsp_error *error)
{
    dnsp_record_view view = {0};
    dnsp_txt_string parts[255];
    uint32_t first = 0, second = 0, third = 0;
    int required = 3;

    if (argc < 3) {
        return invalid("Record requires TYPE TTL DATA");
    }
    if (!record_type(argv[0], &view.type)) {
        return false;
    }
    if (view.type == DNSP_TYPE_ALL || view.type == DNSP_TYPE_NS || view.type == DNSP_TYPE_SOA) {
        return invalid("Writes support only A, AAAA, CNAME, PTR, MX, SRV and TXT");
    }
    if (!number(argv[1], UINT32_MAX, &view.ttl_seconds)) {
        return false;
    }

    if (view.type == DNSP_TYPE_MX) {
        required = 4;
    } else if (view.type == DNSP_TYPE_SRV) {
        required = 6;
    } else if (view.type == DNSP_TYPE_TXT) {
        if (!number(argv[2], 255, &first)) {
            return false;
        }
        if (first == 0) {
            return invalid("TXT requires at least one string");
        }
        required = 3 + (int)first;
    }
    if (argc < required) {
        return invalid("Incomplete record data");
    }

    switch (view.type) {
    case DNSP_TYPE_A:
        view.data.a.address = argv[2];
        break;
    case DNSP_TYPE_AAAA:
        view.data.aaaa.address = argv[2];
        break;
    case DNSP_TYPE_CNAME:
        view.data.cname.target = argv[2];
        break;
    case DNSP_TYPE_PTR:
        view.data.ptr.target = argv[2];
        break;
    case DNSP_TYPE_MX:
        if (!number(argv[2], UINT16_MAX, &first)) {
            return false;
        }
        view.data.mx.preference = (uint16_t)first;
        view.data.mx.exchange = argv[3];
        break;
    case DNSP_TYPE_SRV:
        if (!number(argv[2], UINT16_MAX, &first) ||
            !number(argv[3], UINT16_MAX, &second) ||
            !number(argv[4], UINT16_MAX, &third)) {
            return false;
        }
        view.data.srv.priority = (uint16_t)first;
        view.data.srv.weight = (uint16_t)second;
        view.data.srv.port = (uint16_t)third;
        view.data.srv.target = argv[5];
        break;
    case DNSP_TYPE_TXT:
        for (size_t i = 0; i < first; ++i) {
            parts[i].data = argv[3 + i];
            parts[i].length = strlen(parts[i].data);
        }
        view.data.txt.count = first;
        view.data.txt.strings = parts;
        break;
    default:
        return invalid("Unsupported writable record type");
    }

    *record = dnsp_record_create(&view, error);
    if (*record == NULL) {
        return false;
    }

    *consumed = required;
    return true;
}



static bool parse_zone_create(int argc, char **argv, struct operation *operation)
{
    operation->zone_options.name = operation->zone;
    if (argc >= 2) {
        if (strcmp(argv[1], "domain") == 0) {
            operation->zone_options.scope = DNSP_ZONE_SCOPE_DOMAIN;
        } else if (strcmp(argv[1], "forest") == 0) {
            operation->zone_options.scope = DNSP_ZONE_SCOPE_FOREST;
        } else {
            return invalid("Zone scope must be domain or forest");
        }
    }
    if (argc == 3) {
        if (strcmp(argv[2], "secure") == 0) {
            operation->zone_options.update_mode = DNSP_ZONE_UPDATES_SECURE;
        } else if (strcmp(argv[2], "disabled") == 0) {
            operation->zone_options.update_mode = DNSP_ZONE_UPDATES_DISABLED;
        } else if (strcmp(argv[2], "unsecure") == 0) {
            operation->zone_options.update_mode = DNSP_ZONE_UPDATES_UNSECURE;
        } else {
            return invalid("Update mode must be secure, disabled or unsecure");
        }
    }

    return true;
}

static bool parse_operation(int argc, char **argv, struct operation *operation,
                            dnsp_error *error)
{
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        if (strcmp(argv[0], commands[i].name) == 0) {
            operation->command = &commands[i];
            break;
        }
    }
    if (operation->command == NULL) {
        return invalid("Unknown command");
    }

    --argc;
    ++argv;
    if (argc < operation->command->minimum_args ||
        (operation->command->maximum_args >= 0 && argc > operation->command->maximum_args)) {
        return invalid("Incorrect number of command arguments");
    }
    if (argc > 0) {
        operation->zone = argv[0];
    }
    if (argc > 1) {
        operation->owner = argv[1];
    }

    switch (operation->command->id) {
    case COMMAND_ZONE_CREATE:
        return parse_zone_create(argc, argv, operation);
    case COMMAND_RECORDS:
        operation->filter = DNSP_TYPE_ALL;
        return argc == 2 || record_type(argv[2], &operation->filter);
    case COMMAND_RECORD_ADD:
    case COMMAND_RECORD_UPDATE:
    case COMMAND_RECORD_DELETE:
    case COMMAND_RECORD_TTL: {
        int consumed, start = 2;
        if (operation->command->id == COMMAND_RECORD_TTL) {
            if (!number(argv[2], UINT32_MAX, &operation->ttl_seconds)) {
                return false;
            }
            start = 3;
        }
        if (!parse_record(argc - start, argv + start, &operation->first, &consumed, error)) {
            return false;
        }
        start += consumed;
        if (operation->command->id == COMMAND_RECORD_UPDATE) {
            if (!parse_record(argc - start, argv + start, &operation->second, &consumed, error)) {
                return false;
            }
            start += consumed;
        }
        if (start != argc) {
            return invalid("Unexpected trailing record arguments");
        }
        return true;
    }
    default:
        return true;
    }
}



static const char *zone_type_name(dnsp_zone_type type)
{
    switch (type) {
    case DNSP_ZONE_TYPE_PRIMARY: return "primary";
    case DNSP_ZONE_TYPE_SECONDARY: return "secondary";
    case DNSP_ZONE_TYPE_STUB: return "stub";
    case DNSP_ZONE_TYPE_FORWARDER: return "forwarder";
    case DNSP_ZONE_TYPE_CACHE: return "cache";
    case DNSP_ZONE_TYPE_SECONDARY_CACHE: return "secondary-cache";
    default: return "unknown";
    }
}

static const char *scope_name(dnsp_zone_scope scope)
{
    switch (scope) {
    case DNSP_ZONE_SCOPE_DOMAIN: return "domain";
    case DNSP_ZONE_SCOPE_FOREST: return "forest";
    case DNSP_ZONE_SCOPE_CUSTOM: return "custom";
    default: return "unknown";
    }
}

static const char *update_mode_name(dnsp_zone_update_mode mode)
{
    switch (mode) {
    case DNSP_ZONE_UPDATES_SECURE: return "secure";
    case DNSP_ZONE_UPDATES_DISABLED: return "disabled";
    case DNSP_ZONE_UPDATES_UNSECURE: return "unsecure";
    default: return "unknown";
    }
}

/* Quote arbitrary TXT bytes and optional directory strings without sending
 * terminal control sequences to stdout. This is display text, not shell code.
 */
static void print_bytes(const char *bytes, size_t size)
{
    putchar('"');
    for (size_t i = 0; i < size; ++i) {
        unsigned char byte = (unsigned char)bytes[i];
        if (byte == '\\' || byte == '"') {
            putchar('\\');
            putchar(byte);
        } else if (byte >= 0x20 && byte <= 0x7e) {
            putchar(byte);
        } else {
            printf("\\x%02x", (unsigned)byte);
        }
    }
    putchar('"');
}

static void print_optional(const char *label, const char *text)
{
    printf("%s=", label);
    if (text == NULL) {
        fputs("unavailable", stdout);
    } else {
        print_bytes(text, strlen(text));
    }
    putchar('\n');
}

static const char *transfer_policy_name(dnsp_zone_transfer_policy policy)
{
    switch (policy) {
    case DNSP_ZONE_TRANSFER_ANY: return "any";
    case DNSP_ZONE_TRANSFER_NS_ONLY: return "ns_only";
    case DNSP_ZONE_TRANSFER_LIST_ONLY: return "list_only";
    case DNSP_ZONE_TRANSFER_DISABLED: return "disabled";
    default: return "unknown";
    }
}

static const char *notify_policy_name(dnsp_zone_notify_policy policy)
{
    switch (policy) {
    case DNSP_ZONE_NOTIFY_DISABLED: return "disabled";
    case DNSP_ZONE_NOTIFY_ALL_SECONDARIES: return "all_secondaries";
    case DNSP_ZONE_NOTIFY_LIST_ONLY: return "list_only";
    default: return "unknown";
    }
}

static void print_address_list(const char *label, const dnsp_address_list *list)
{
    printf("%s=[", label);
    for (size_t i = 0; i < list->count; ++i) {
        if (i != 0) {
            fputs(", ", stdout);
        }
        print_bytes(list->addresses[i], strlen(list->addresses[i]));
    }
    puts("]");
}

static void print_partition_flags(uint32_t flags)
{
    const struct { uint32_t bit; const char *name; } known[] = {
        {DNSP_DP_AUTOCREATED, "autocreated"}, {DNSP_DP_LEGACY, "legacy"},
        {DNSP_DP_DOMAIN_DEFAULT, "domain_default"}, {DNSP_DP_FOREST_DEFAULT, "forest_default"},
        {DNSP_DP_ENLISTED, "enlisted"}, {DNSP_DP_DELETED, "deleted"},
    };
    bool first = true;

    printf("directory_partition_flags=0x%08" PRIx32 " [", flags);
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); ++i) {
        if ((flags & known[i].bit) != 0) {
            printf("%s%s", first ? "" : ", ", known[i].name);
            first = false;
        }
    }
    puts("]");
}

static void print_zone_properties(const dnsp_zone_properties *properties)
{
    printf("auto_created=%u\n", (unsigned)properties->storage.is_auto_created);
    print_optional("data_file", properties->storage.data_file);
    print_address_list("masters", &properties->transfer.masters);
    printf("transfer_policy=%s\nnotify_policy=%s\n",
           transfer_policy_name(properties->transfer.policy),
           notify_policy_name(properties->transfer.notify_policy));
    print_address_list("secondaries", &properties->transfer.secondaries);
    print_address_list("notify_servers", &properties->transfer.notify_servers);
    printf("uses_wins=%u\nuses_nbstat=%u\naging=%u\n",
           (unsigned)properties->storage.uses_wins, (unsigned)properties->storage.uses_nbstat,
           (unsigned)properties->aging.enabled);
    printf("no_refresh_interval_hours=%" PRIu32 "\nrefresh_interval_hours=%" PRIu32
           "\navailable_for_scavenge_time_hours=%" PRIu32 "\n",
           properties->aging.no_refresh_interval_hours, properties->aging.refresh_interval_hours,
           properties->aging.available_for_scavenge_time_hours);
    print_address_list("scavenge_servers", &properties->aging.scavenge_servers);
    printf("rpc_structure_version=0x%" PRIx32 "\nforwarder_timeout_seconds=%" PRIu32
           "\nforwarder_slave=%u\n", properties->rpc_structure_version,
           properties->forwarding.timeout_seconds, (unsigned)properties->forwarding.is_slave);
    print_address_list("local_masters", &properties->transfer.local_masters);
    print_partition_flags(properties->directory_partition_flags);
    printf("last_successful_soa_check=%" PRIu32 "\nlast_successful_transfer=%" PRIu32
           "\nqueued_for_background_load=%u\nbackground_loading=%u\n"
           "last_transfer_attempt=%" PRIu32 "\nlast_transfer_result=%" PRIu32 "\n",
           properties->status.last_successful_soa_check, properties->status.last_successful_transfer,
           (unsigned)properties->status.is_queued_for_background_load,
           (unsigned)properties->status.is_background_loading,
           properties->status.last_transfer_attempt, properties->status.last_transfer_result);
}

static void print_record(const dnsp_record_view *view)
{
    printf("%s\t%" PRIu32 "\t", record_type_name(view->type), view->ttl_seconds);
    switch (view->type) {
    case DNSP_TYPE_A:
        fputs(view->data.a.address, stdout);
        break;
    case DNSP_TYPE_AAAA:
        fputs(view->data.aaaa.address, stdout);
        break;
    case DNSP_TYPE_CNAME:
        fputs(view->data.cname.target, stdout);
        break;
    case DNSP_TYPE_PTR:
        fputs(view->data.ptr.target, stdout);
        break;
    case DNSP_TYPE_NS:
        fputs(view->data.ns.target, stdout);
        break;
    case DNSP_TYPE_MX:
        printf("%u %s", (unsigned)view->data.mx.preference, view->data.mx.exchange);
        break;
    case DNSP_TYPE_SRV:
        printf("%u %u %u %s", (unsigned)view->data.srv.priority,
               (unsigned)view->data.srv.weight, (unsigned)view->data.srv.port,
               view->data.srv.target);
        break;
    case DNSP_TYPE_TXT:
        printf("%zu", view->data.txt.count);
        for (size_t i = 0; i < view->data.txt.count; ++i) {
            putchar(' ');
            print_bytes(view->data.txt.strings[i].data, view->data.txt.strings[i].length);
        }
        break;
    case DNSP_TYPE_SOA:
        printf("%s %s %" PRIu32 " %" PRIu32 " %" PRIu32 " %" PRIu32 " %" PRIu32,
               view->data.soa.primary_server, view->data.soa.administrator,
               view->data.soa.serial, view->data.soa.refresh_seconds,
               view->data.soa.retry_seconds, view->data.soa.expire_seconds,
               view->data.soa.minimum_ttl_seconds);
        break;
    default:
        fputs("unsupported", stdout);
    }
    putchar('\n');
}



static bool list_zones(dnsp_client *client, dnsp_error *error)
{
    dnsp_zone_list *zones = dnsp_zones_list(client, error);
    if (zones == NULL) {
        return false;
    }

    puts("NAME\tTYPE\tDIRECTION\tAD_INTEGRATED");
    for (size_t i = 0; i < dnsp_zone_list_count(zones); ++i) {
        dnsp_zone_info info = dnsp_zone_list_get(zones, i, error);
        if (error->code != DNSP_OK) {
            break;
        }
        printf("%s\t%s\t%s\t%u\n", info.name, zone_type_name(info.type),
               info.is_reverse ? "reverse" : "forward", (unsigned)info.is_ds_integrated);
    }

    dnsp_zone_list_free(zones);
    return error->code == DNSP_OK;
}

static bool zone_info(dnsp_client *client, const char *name, dnsp_error *error)
{
    dnsp_zone *zone = dnsp_zone_query(client, name, error);
    if (zone == NULL) {
        return false;
    }

    dnsp_zone_info info = dnsp_zone_get_info(zone, error);
    if (error->code == DNSP_OK) {
        const dnsp_zone_properties *properties = dnsp_zone_get_properties(zone, error);
        if (properties == NULL) {
            dnsp_zone_free(zone);
            return false;
        }

        printf("name=%s\ntype=%s\nscope=%s\nupdates=%s\n", info.name,
               zone_type_name(info.type), scope_name(info.scope), update_mode_name(info.update_mode));
        print_optional("directory_partition", info.directory_partition);
        print_optional("directory_dn", info.directory_dn);
        printf("reverse=%u\nds_integrated=%u\nread_only=%u\npaused=%u\nshutdown=%u\n",
               (unsigned)info.is_reverse, (unsigned)info.is_ds_integrated,
               (unsigned)info.is_read_only, (unsigned)info.is_paused, (unsigned)info.is_shutdown);
        print_zone_properties(properties);
    }

    dnsp_zone_free(zone);
    return error->code == DNSP_OK;
}

static bool list_nodes(dnsp_client *client, const struct operation *operation, dnsp_error *error)
{
    dnsp_node_list *nodes = dnsp_nodes_list(client, operation->zone, operation->owner, error);
    if (nodes == NULL) {
        return false;
    }

    puts("NAME\tHAS_RECORDS\tHAS_CHILDREN");
    for (size_t i = 0; i < dnsp_node_list_count(nodes); ++i) {
        dnsp_node_info info = dnsp_node_list_get(nodes, i, error);
        if (error->code != DNSP_OK) {
            break;
        }
        printf("%s\t%u\t%u\n", info.name,
               (unsigned)(info.record_count != 0), (unsigned)(info.child_count != 0));
    }

    dnsp_node_list_free(nodes);
    return error->code == DNSP_OK;
}

static bool list_records(dnsp_client *client, const struct operation *operation, dnsp_error *error)
{
    dnsp_record_list *records = dnsp_records_list(client, operation->zone,
                                                 operation->owner, operation->filter, error);
    if (records == NULL) {
        return false;
    }

    puts("TYPE\tTTL\tDATA");
    for (size_t i = 0; i < dnsp_record_list_count(records); ++i) {
        const dnsp_record *record = dnsp_record_list_get(records, i, error);
        if (error->code != DNSP_OK) {
            break;
        }
        dnsp_record_view view;
        dnsp_record_get(record, &view, error);
        if (error->code != DNSP_OK) {
            break;
        }
        print_record(&view);
    }

    dnsp_record_list_free(records);
    return error->code == DNSP_OK;
}



static void print_step(FILE *stream, const char *name, const dnsp_step_result *step)
{
    const char *state;
    switch (step->state) {
    case DNSP_STEP_NOT_STARTED: state = "NOT_STARTED"; break;
    case DNSP_STEP_SUCCEEDED: state = "SUCCEEDED"; break;
    case DNSP_STEP_FAILED: state = "FAILED"; break;
    case DNSP_STEP_OUTCOME_UNKNOWN: state = "OUTCOME_UNKNOWN"; break;
    default: state = "UNKNOWN";
    }

    fprintf(stream, "%s: %s %s (source=%" PRIu32 ", native=0x%08" PRIx32 ") %s\n",
            name, state, dnsp_status_name(step->error.code), step->error.source,
            step->error.native_code, step->error.message);
}

static bool execute(dnsp_client *client, const struct operation *operation, dnsp_error *error)
{
    switch (operation->command->id) {
    case COMMAND_ZONES:
        return list_zones(client, error);
    case COMMAND_ZONE_INFO:
        return zone_info(client, operation->zone, error);
    case COMMAND_NODES:
        return list_nodes(client, operation, error);
    case COMMAND_RECORDS:
        return list_records(client, operation, error);
    case COMMAND_ZONE_CREATE: {
        dnsp_zone_create_result result = dnsp_zone_create(client, &operation->zone_options, error);
        FILE *stream = error->code == DNSP_OK ? stdout : stderr;
        print_step(stream, "create", &result.create);
        print_step(stream, "configure_updates", &result.configure_updates);
        break;
    }
    case COMMAND_ZONE_DELETE:
        dnsp_zone_delete(client, operation->zone, error);
        break;
    case COMMAND_RECORD_ADD:
        dnsp_record_add(client, operation->zone, operation->owner, operation->first, error);
        break;
    case COMMAND_RECORD_UPDATE:
        dnsp_record_update(client, operation->zone, operation->owner,
                           operation->first, operation->second, error);
        break;
    case COMMAND_RECORD_DELETE:
        dnsp_record_delete(client, operation->zone, operation->owner, operation->first, error);
        break;
    case COMMAND_RECORD_TTL:
        dnsp_record_update_ttl(client, operation->zone, operation->owner,
                               operation->first, operation->ttl_seconds, error);
        break;
    }

    if (error->code != DNSP_OK) {
        return false;
    }
    printf("%s: OK\n", operation->command->name);
    return true;
}



int main(int argc, char **argv)
{
    struct options options = {0};
    struct operation operation = {0};
    dnsp_error error = {0};
    dnsp_client *client = NULL;
    int result = 2;

    int index = parse_options(argc, argv, &options);
    if (index == -1) {
        usage();
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (index == 0) {
        return 2;
    }
    if (index == argc) {
        invalid("A command is required");
        return 2;
    }
    if (options.connection.server == NULL || options.connection.auth.kerberos.ccache_name == NULL) {
        invalid("Both --server and --ccache are required");
        return 2;
    }
    if (!parse_operation(argc - index, argv + index, &operation, &error)) {
        if (error.code != DNSP_OK) {
            print_error("record input", &error);
            result = error.code == DNSP_ERROR_NO_MEMORY ? 1 : 2;
        }
        goto done;
    }
    if (operation.command->writes && !options.allow_write) {
        invalid("Write command refused: pass --write before the command to opt in");
        goto done;
    }

    result = 1;
    client = dnsp_client_open(&options.connection, &error);
    if (client == NULL) {
        print_error("connect", &error);
        goto done;
    }
    if (!execute(client, &operation, &error)) {
        print_error(operation.command->name, &error);
        goto done;
    }
    result = 0;

done:
    dnsp_client_close(client);
    dnsp_record_free(operation.second);
    dnsp_record_free(operation.first);
    if (fflush(stdout) != 0) {
        fputs("Cannot write stdout; this does not imply a server write was rolled back.\n", stderr);
        result = 1;
    }
    return result;
}
