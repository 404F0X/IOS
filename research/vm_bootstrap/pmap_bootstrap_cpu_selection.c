/*
 * Readable, independent ml_parse_cpu_topology reference for the J717AP ADT.
 *
 * Selection: xnu-10063.141.1/osfmk/arm64/machine_routines.c:1018-1147.
 * Layout and stores: 21G93 target.asm, 0xfffffe000815b938..815c204.
 * 21G93 reads "die-id" and updates max_die_id (815b988..815ba44).
 * The corresponding public source uses a constant die_id.
 *
 * Input is the little-endian /cpus node itself.
 * Output buffers are caller-supplied KC cold bytes: 10 * 0x78 CPU bytes,
 * 2 * 0x48 cluster bytes and a 0x70-byte observation window. The initial
 * 0x58 bytes of that window are topology info. The next four bytes belong
 * to arm64_eventi. Guest bases in info+0x18 and info+0x20 remain unchanged.
 *
 * A row is complete immediately before its sptm_register_cpu call.  limit
 * caps the number of logical rows reached, independently of cpus=10.
 * The cursor API also exposes ordinary multi-row accumulation and the final
 * physical-cluster offsets. The post-iteration component publishes the chip
 * revision and the two thread registers. Registration remains external.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "pmap_bootstrap_cpu_selection.h"

enum {
    CPU_BYTES = 0x78, CLUSTER_BYTES = 0x48,
    CPU_CAPACITY = 10, CLUSTER_CAPACITY = 2,
    INFO_NUM_CPUS = 0x04, INFO_MAX_CPU = 0x08,
    INFO_NUM_CLUSTERS = 0x0c, INFO_MAX_CLUSTER = 0x10,
    INFO_MAX_DIE = 0x14, INFO_CPUS = 0x18, INFO_CLUSTERS = 0x20,
    INFO_BOOT_CPU = 0x28, INFO_BOOT_CLUSTER = 0x30,
    INFO_REVISION = 0x38, INFO_CLUSTER_TYPES = 0x3c, INFO_TYPE_CPUS = 0x40,
    INFO_TYPE_CLUSTERS = 0x4c
};

enum property_id {
    DT_NAME, DT_STATE, DT_DIE, DT_REG,
    DT_L2_PENALTY, DT_L2_SIZE, DT_L2_ID, DT_L3_SIZE, DT_L3_ID,
    DT_UTTDBG, DT_IMPL, DT_CORESIGHT, DT_CLUSTER_TYPE,
    DT_ACC, DT_CPM, DT_DIE_CLUSTER, DT_CLUSTER_CORE, DT_REVISION, DT_PROPERTY_COUNT
};

static const char *const property_names[DT_PROPERTY_COUNT] = {
    "name", "state", "die-id", "reg",
    "l2-access-penalty", "l2-cache-size", "l2-cache-id",
    "l3-cache-size", "l3-cache-id", "cpu-uttdbg-reg", "cpu-impl-reg",
    "coresight-reg", "cluster-type", "acc-impl-reg", "cpm-impl-reg",
    "die-cluster-id", "cluster-core-id", "chip-revision"
};

typedef struct {
    const unsigned char *data;
    uint32_t size;
} property;

typedef struct {
    property properties[DT_PROPERTY_COUNT];
    uint32_t children;
} dt_node;

static uint64_t read_le(const unsigned char *p, size_t size)
{
    uint64_t value = 0;
    for (size_t i = 0; i < size; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void write_le(unsigned char *p, uint64_t value, size_t size)
{
    for (size_t i = 0; i < size; ++i)
        p[i] = (unsigned char)(value >> (8 * i));
}

static uint32_t read32(const unsigned char *p)
{
    return (uint32_t)read_le(p, 4);
}

static void write32(unsigned char *p, uint32_t value)
{
    write_le(p, value, 4);
}

static void increment32(unsigned char *p)
{
    write32(p, read32(p) + 1);
}

static void maximum32(unsigned char *p, uint32_t value)
{
    if (read32(p) < value)
        write32(p, value);
}

/* An Apple flattened DT node: counts, then 32-byte name/u32 size/value
 * properties padded to four bytes, then child nodes.  Length bit 31 is a
 * property flag, not part of the payload size.  First matching property wins,
 * as in SecureDTGetProperty.  No unaligned host integer loads are used. */
static int read_node(const unsigned char *tree, size_t bytes, size_t *cursor,
                     dt_node *node)
{
    size_t p = *cursor;
    if (p > bytes || bytes - p < 8)
        return -1;
    uint32_t count = read32(tree + p);
    memset(node, 0, sizeof(*node));
    node->children = read32(tree + p + 4);
    p += 8;
    for (uint32_t i = 0; i < count; ++i) {
        if (bytes - p < 36)
            return -1;
        const unsigned char *name = tree + p;
        size_t length = read32(name + 32) & UINT32_C(0x7fffffff);
        p += 36;
        if (length > bytes - p)
            return -1;
        for (unsigned j = 0; j < DT_PROPERTY_COUNT; ++j) {
            size_t name_length = strlen(property_names[j]) + 1;
            if (!node->properties[j].data &&
                memcmp(name, property_names[j], name_length) == 0) {
                node->properties[j].data = tree + p;
                node->properties[j].size = (uint32_t)length;
                break;
            }
        }
        p += length;
        size_t padding = (4 - (length & 3)) & 3;
        if (padding > bytes - p)
            return -1;
        p += padding;
    }
    *cursor = p;
    return 0;
}

/* Entry iterators visit immediate children.  Descendants still need to be
 * skipped structurally so the next immediate child starts at the right byte. */
static int skip_descendants(const unsigned char *tree, size_t bytes,
                            size_t *cursor, uint32_t children)
{
    size_t pending = children;
    while (pending) {
        dt_node ignored;
        if (pending > (bytes - *cursor) / 8 ||
            read_node(tree, bytes, cursor, &ignored) < 0)
            return -1;
        --pending;
        if ((size_t)ignored.children > SIZE_MAX - pending)
            return -1;
        pending += ignored.children;
    }
    return 0;
}

/* ml_readprop accepts exactly 1, 2, 4 or 8 bytes and zero-extends them. */
static int integer_property(const dt_node *node, enum property_id id,
                            uint64_t fallback, int mandatory, uint32_t *out)
{
    property prop = node->properties[id];
    if (!prop.data) {
        if (mandatory)
            return -1;
        *out = (uint32_t)fallback;
        return 0;
    }
    if (prop.size != 1 && prop.size != 2 &&
        prop.size != 4 && prop.size != 8)
        return -1;
    *out = (uint32_t)read_le(prop.data, prop.size);
    return 0;
}

/* Absent register ranges leave the caller's cold bytes untouched. */
static int register_range(const dt_node *node, enum property_id id,
                          unsigned char *destination)
{
    property prop = node->properties[id];
    if (!prop.data)
        return 0;
    if (prop.size != 16)
        return -1;
    memcpy(destination, prop.data, 16);
    return 0;
}

static int boot_cpu(const dt_node *node)
{
    property state = node->properties[DT_STATE];
    if (!state.data)
        return -1;
    /* Exact strncmp(state, "running", propSize) behavior, including prefixes
     * and a zero-length property, without reading beyond the string literal. */
    if (state.size <= 7)
        return memcmp(state.data, "running", state.size) == 0;
    return memcmp(state.data, "running", 7) == 0 && state.data[7] == 0;
}

/* pexpert/gen/bootargs.c:61, 320, 355 and 403. Only the two numeric CPU
 * keys are queried here. The spelling of the radix prefixes is significant.
 * A nonnumeric value copies a short string into the existing scalar. */
static uint64_t cpu_argument_value(const unsigned char *s, size_t n,
                                   uint64_t previous, unsigned width)
{
    if (!n) return 1;  /* bare key */
    const unsigned char *value = s + 1, *end = s + n;
    const unsigned char *p = value;
    int negative = p < end && *p == '-';
    if (negative) ++p;
    unsigned base = 10;
    uint64_t number = 0;
    if (p == end || *p < '0' || *p > '9') goto string_value;
    if (*p == '0' && ++p < end) {
        if (*p == 'x') { base = 16; ++p; }
        else if (*p == 'b') { base = 2; ++p; }
        else if (*p >= '0' && *p <= '7') base = 8;
        else goto string_value;
    }
    while (p < end) {
        unsigned ch = *p++, digit;
        if (ch >= '0' && ch <= '9') digit = ch - '0';
        else if (base == 16 && ch >= 'a' && ch <= 'f') digit = ch - 'a' + 10;
        else if (base == 16 && ch >= 'A' && ch <= 'F') digit = ch - 'A' + 10;
        else if (p == end && (ch == 'k' || ch == 'K')) { number <<= 10; break; }
        else if (p == end && (ch == 'm' || ch == 'M')) { number <<= 20; break; }
        else if (p == end && (ch == 'g' || ch == 'G')) { number <<= 30; break; }
        else goto string_value;
        if (digit >= base) goto string_value;
        number = number * base + digit;
    }
    return negative ? UINT64_C(0) - number : number;
string_value: {
        unsigned char bytes[8];
        write_le(bytes, previous, width);
        size_t length = n - 1 < width ? n - 1 : width - 1;
        memcpy(bytes, value, length);
        bytes[length] = 0;
        return read_le(bytes, width);
    }
}

static int scalar_argument(const unsigned char *line, const unsigned char *end,
                           const char *key, unsigned size, uint64_t *value)
{
    size_t length = strlen(key);
    int found = 0;
    const unsigned char *p = line;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t')) ++p;
        const unsigned char *name = p;
        while (p < end && *p != '=' && *p != ' ' && *p != '\t') ++p;
        size_t n = (size_t)(p - name);
        const unsigned char *arg = p;
        while (p < end && *p != ' ' && *p != '\t') ++p;
        /* With whitespace before '=', PE skips the assignment. */
        if (arg == p) {
            while (p < end && (*p == ' ' || *p == '\t')) ++p;
            if (p < end && *p == '=') continue;
        }
        size_t width = *arg == '=' ? (size_t)(p - arg) : 0;
        if (n == length && !memcmp(name, key, n)) {
            *value = cpu_argument_value(arg, width, *value, size);
            found = 1;
        }
    }
    return found;
}

int vm_boot_argument8(const unsigned char *line, size_t room, const char *key, uint8_t *value)
{
    if (!line || !key || !key[0] || !value || room > 1024) return -1;
    const unsigned char *end = memchr(line, 0, room);
    if (!end) return -1;
    uint64_t result = *value;
    int found = scalar_argument(line, end, key, 1, &result);
    if (found) *value = (uint8_t)result;
    return found;
}

int vm_boot_argument32(const unsigned char *line, size_t room, const char *key, uint32_t *value)
{
    if (!line || !key || !key[0] || !value || room > 1024) return -1;
    const unsigned char *end = memchr(line, 0, room);
    if (!end) return -1;
    uint64_t result = *value;
    int found = scalar_argument(line, end, key, 4, &result);
    if (found) *value = (uint32_t)result;
    return found;
}

int vm_boot_argument64(const unsigned char *line, size_t room, const char *key, uint64_t *value)
{
    if (!line || !key || !key[0] || !value || room > 1024) return -1;
    const unsigned char *end = memchr(line, 0, room);
    if (!end) return -1;
    return scalar_argument(line, end, key, 8, value);
}

int vm_boot_cpu_arguments(const unsigned char *line, size_t room, vm_boot_cpu_options *out)
{
    if (!line || !out || room > 1024) return -1;
    const unsigned char *end = memchr(line, 0, room);
    if (!end) return -1;
    *out = (vm_boot_cpu_options){ .mask = UINT64_MAX, .command_bytes = (uint32_t)(end - line) };
    uint64_t limit = CPU_CAPACITY;
    out->limit_present = scalar_argument(line, end, "cpus", 4, &limit);
    out->limit = (uint32_t)limit;
    out->mask_present = scalar_argument(line, end, "cpumask", 8, &out->mask);
    return 0;
}

void vm_boot_topology_rows_begin(vm_boot_topology_cursor *state, uint64_t mask,
                                 unsigned char offsets[16])
{
    memset(state, 0, sizeof(*state));
    state->mask = mask;
    state->cpu_limit = CPU_CAPACITY;
    for (unsigned i = 0; i < CLUSTER_CAPACITY; ++i) {
        state->physical_to_logical[i] = -1;
        write_le(offsets + 8 * i, UINT64_MAX, 8);
    }
}

int vm_boot_topology_rows_next(const unsigned char *tree, size_t bytes,
                               unsigned char *cpu_rows, unsigned char *clusters,
                               unsigned char *info, unsigned char *config_correct,
                               vm_boot_topology_cursor *state)
{
    if (!tree || !cpu_rows || !clusters || !info || !config_correct || !state)
        return -1;
    const unsigned cpus_boot_arg = state->cpu_limit;
    if (state->done)
        return 0;
    size_t cursor = (size_t)state->cursor;
    if (!state->initialized) {
        dt_node root;
        if (read_node(tree, bytes, &cursor, &root) < 0)
            return -1;
        property name = root.properties[DT_NAME];
        if (!name.data || name.size < 5 || memcmp(name.data, "cpus", 5))
            return -1;
        state->cursor = cursor;
        state->children = root.children;
        state->initialized = 1;
    }

    /* These are guest addresses, never host addresses of the byte buffers. */
    uint64_t cpu_base = read_le(info + INFO_CPUS, 8);
    uint64_t cluster_base = read_le(info + INFO_CLUSTERS, 8);
    while (state->visited < state->children) {
        unsigned logical = read32(info + INFO_NUM_CPUS);
        dt_node node;
        if (read_node(tree, bytes, &cursor, &node) < 0 ||
            skip_descendants(tree, bytes, &cursor, node.children) < 0)
            return -1;
        state->cursor = cursor;
        ++state->visited;
        int is_boot = boot_cpu(&node);
        if (is_boot < 0)
            return -1;
        int enabled = (state->mask & 1) != 0;
        state->mask >>= 1;
        if (is_boot && !enabled)
            *config_correct = 0;
        if (!is_boot && !enabled)
            continue;
        if (logical >= cpus_boot_arg - 1 &&
            read_le(info + INFO_BOOT_CPU, 8) == 0 && !is_boot)
            continue;
        if (logical >= cpus_boot_arg) {
            state->done = 1;
            return 0;
        }
        if (logical >= CPU_CAPACITY)
            return -2;
        unsigned char *cpu = cpu_rows + logical * CPU_BYTES;
        write32(info + INFO_NUM_CPUS, logical + 1);
        write32(cpu, logical);
        maximum32(info + INFO_MAX_CPU, logical);

        uint32_t die, physical, type_char, type;
        if (integer_property(&node, DT_DIE, 0, 0, &die) < 0 ||
            integer_property(&node, DT_REG, 0, 1, &physical) < 0)
            return -1;
        write32(cpu + 0x0c, die);
        maximum32(info + INFO_MAX_DIE, die);
        write32(cpu + 0x04, physical);
        static const enum property_id cache_properties[] = {
            DT_L2_PENALTY, DT_L2_SIZE, DT_L2_ID, DT_L3_SIZE, DT_L3_ID
        };
        for (unsigned i = 0; i < sizeof(cache_properties) /
                                 sizeof(cache_properties[0]); ++i) {
            uint32_t value;
            if (integer_property(&node, cache_properties[i], 0, 0, &value) < 0)
                return -1;
            write32(cpu + 0x14 + 4 * i, value);
        }
        if (register_range(&node, DT_UTTDBG, cpu + 0x48) < 0 ||
            register_range(&node, DT_IMPL, cpu + 0x30) < 0 ||
            register_range(&node, DT_CORESIGHT, cpu + 0x60) < 0 ||
            integer_property(&node, DT_CLUSTER_TYPE, 0, 0, &type_char) < 0)
            return -1;
        type = type_char == 'E' ? 1U : type_char == 'P' ? 2U : 0U;
        write32(cpu + 0x10, type);
        increment32(info + INFO_TYPE_CPUS + 4 * type);

        unsigned physical_cluster = (physical >> 8) & 0xff;
        if (physical_cluster >= CLUSTER_CAPACITY)
            return -2;
        unsigned cluster_id = state->physical_to_logical[physical_cluster] < 0 ?
            read32(info + INFO_NUM_CLUSTERS) :
            (unsigned)state->physical_to_logical[physical_cluster];
        if (cluster_id >= CLUSTER_CAPACITY)
            return -2;
        write32(cpu + 0x08, cluster_id);
        unsigned char *cluster = clusters + cluster_id * CLUSTER_BYTES;
        if (read32(cluster + 0x08) == 0) {
            increment32(info + INFO_NUM_CLUSTERS);
            maximum32(info + INFO_MAX_CLUSTER, cluster_id);
            write32(info + INFO_CLUSTER_TYPES,
                    read32(info + INFO_CLUSTER_TYPES) | (UINT32_C(1) << type));
            write32(cluster, cluster_id);
            write32(cluster + 0x04, type);
            write32(cluster + 0x0c, logical);
            state->physical_to_logical[physical_cluster] = (int64_t)cluster_id;
            increment32(info + INFO_TYPE_CLUSTERS + 4 * type);
            if (register_range(&node, DT_ACC, cluster + 0x20) < 0 ||
                register_range(&node, DT_CPM, cluster + 0x38) < 0)
                return -1;
        }
        if ((physical & 0xff) > state->maximum_aff0[physical_cluster])
            state->maximum_aff0[physical_cluster] = physical & 0xff;
        uint32_t die_cluster, cluster_core;
        if (integer_property(&node, DT_DIE_CLUSTER, physical_cluster, 0,
                             &die_cluster) < 0 ||
            integer_property(&node, DT_CLUSTER_CORE, physical & 0xff, 0,
                             &cluster_core) < 0)
            return -1;
        write32(cpu + 0x70, die_cluster);
        write32(cpu + 0x74, cluster_core);
        increment32(cluster + 0x08);
        write_le(cluster + 0x10,
                 read_le(cluster + 0x10, 8) | (UINT64_C(1) << logical), 8);
        if (is_boot) {
            write_le(info + INFO_BOOT_CPU, cpu_base + logical * CPU_BYTES, 8);
            write_le(info + INFO_BOOT_CLUSTER,
                     cluster_base + cluster_id * CLUSTER_BYTES, 8);
        }
        /* Stop point for this row: immediately before sptm_register_cpu. */
        return 1;
    }
    if (cursor != bytes)
        return -1;
    state->done = 1;
    return 0;
}

unsigned vm_boot_topology_rows_offsets(const vm_boot_topology_cursor *state,
                                      unsigned char offsets[16])
{
    unsigned next = 0;
    for (unsigned i = 0; i < CLUSTER_CAPACITY; ++i) {
        if (state->physical_to_logical[i] != -1) {
            write_le(offsets + 8 * i, next, 8);
            next += (unsigned)state->maximum_aff0[i] + 1;
        }
    }
    return next;
}

int vm_boot_cpu_rows(const unsigned char *tree, size_t bytes,
                     unsigned char *cpu_rows, unsigned char *clusters,
                     unsigned char *info, unsigned limit, uint64_t mask,
                     unsigned char *config_correct)
{
    vm_boot_topology_cursor state;
    unsigned char offsets[16];
    vm_boot_topology_rows_begin(&state, mask, offsets);
    if (!info)
        return -1;
    while (read32(info + INFO_NUM_CPUS) < limit) {
        int result = vm_boot_topology_rows_next(tree, bytes, cpu_rows, clusters,
                                               info, config_correct, &state);
        if (result < 0)
            return result;
        if (!result)
            break;
    }
    return (int)read32(info + INFO_NUM_CPUS);
}

/* device_tree.c:283 ff. The serialized order is depth-first. On success
 * startingP points just past the matching name, even when more properties
 * follow it. The subsequent property lookup uses a separate local cursor. */
static int chip_revision(const unsigned char *tree, size_t bytes, uint64_t address,
                         vm_boot_topology_publication *output, uint32_t *revision)
{
    size_t cursor = 0, pending = 1;
    *revision = 0xff;
    while (pending) {
        size_t start = cursor;
        dt_node node;
        if (pending > (bytes - cursor) / 8 ||
            read_node(tree, bytes, &cursor, &node) < 0 ||
            !read32(tree + start))
            return -1;
        property name = node.properties[DT_NAME];
        if (name.data && name.size >= sizeof("arm-io") &&
            !memcmp(name.data, "arm-io", sizeof("arm-io"))) {
            size_t after_name = (size_t)(name.data - tree) + name.size;
            after_name += (4 - (after_name & 3)) & 3;
            output->search_cursor = address + after_name;
            output->arm_io = address + start;
            return integer_property(&node, DT_REVISION, 0xff, 0, revision);
        }
        --pending;
        if (node.children > SIZE_MAX - pending)
            return -1;
        pending += node.children;
    }
    output->search_cursor = address + cursor;
    return 0;
}

static int boot_row(const unsigned char *info, const unsigned char *cpu_rows,
                    const unsigned char **row)
{
    uint64_t base = read_le(info + INFO_CPUS, 8);
    uint64_t boot = read_le(info + INFO_BOOT_CPU, 8);
    if (!boot)
        return 0;
    uint64_t offset = boot - base;
    if (boot < base || offset % CPU_BYTES || offset / CPU_BYTES >= CPU_CAPACITY ||
        offset / CPU_BYTES >= read32(info + INFO_NUM_CPUS))
        return -1;
    *row = cpu_rows + offset;
    return 1;
}

/* ml_parse_cpu_topology, 21G93 815C240..815C300. This publication precedes
 * the first boot_cpu load, so an absent boot row does not prevent it. */
int vm_boot_topology_revision(const unsigned char *tree, size_t bytes,
                              uint64_t tree_address, unsigned char *info,
                              vm_boot_topology_publication *publication)
{
    if (!tree || !info || !publication ||
        bytes > UINT64_MAX - tree_address)
        return -1;
    vm_boot_topology_publication result = {0};
    uint32_t revision;
    if (chip_revision(tree, bytes, tree_address, &result, &revision) < 0)
        return -1;
    write32(info + INFO_REVISION, revision);
    publication->search_cursor = result.search_cursor;
    publication->arm_io = result.arm_io;
    return 1;
}

/* ml_parse_cpu_topology, 21G93 815C240..815C320. */
int vm_boot_topology_publish(const unsigned char *tree, size_t bytes,
                             uint64_t tree_address, unsigned char *info,
                             const unsigned char *cpu_rows,
                             vm_boot_topology_publication *publication)
{
    if (!cpu_rows)
        return -1;
    int revised = vm_boot_topology_revision(tree, bytes, tree_address, info,
                                           publication);
    if (revised != 1)
        return revised;
    const unsigned char *row;
    int found = boot_row(info, cpu_rows, &row);
    if (found != 1)
        return found;
    publication->tpidr_el0 = (read32(row) & 0xfff) |
        ((read32(row + 8) & 0xff) << 12);
    publication->tpidrro_el0 = 0;
    return 1;
}

/* arm_init_sptm.c:691..694 reads the published row's logical ID. */
int vm_boot_master_cpu(const unsigned char *info, const unsigned char *cpu_rows,
                       unsigned char *master, unsigned char *cpu_data)
{
    const unsigned char *row;
    int found = boot_row(info, cpu_rows, &row);
    if (found != 1)
        return found;
    uint32_t logical = read32(row);
    write32(master, logical);
    write_le(cpu_data, logical, 2);
    return 1;
}
