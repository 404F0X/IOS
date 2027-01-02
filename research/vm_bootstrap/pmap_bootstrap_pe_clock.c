/* Independent PE_identify_machine and pe_arm_get_soc_base_phys semantics.
 * Public source: xnu-10063.141.1/pexpert/arm/pe_identify_machine.c:33..187.
 * Layout: pexpert/pexpert/pexpert.h clock_frequency_info_t; 21G93 uses
 * K+ABA45A0..ABA4668. This component performs no MMIO or hardware service. */
#include "pmap_bootstrap_pe_clock.h"
#include <string.h>

typedef struct { const unsigned char *data; uint32_t size; size_t after; } prop;
typedef struct { uint32_t children; size_t first_child; } node;

static uint64_t le(const unsigned char *p, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void store(unsigned char *p, uint64_t v)
{
    for (size_t i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i));
}

static int name_is(const unsigned char *p, const char *name)
{
    size_t n = strlen(name);
    return n < 32 && !memcmp(p, name, n) && p[n] == 0;
}

static int parse(const unsigned char *tree, size_t bytes, size_t at,
                 const char *wanted, node *out, prop *value)
{
    if (at > bytes || bytes - at < 8) return -1;
    uint32_t count = (uint32_t)le(tree + at, 4);
    out->children = (uint32_t)le(tree + at + 4, 4);
    at += 8;
    if (!count || count > (bytes - at) / 36) return -1;
    if (value) memset(value, 0, sizeof(*value));
    for (uint32_t i = 0; i < count; ++i) {
        if (bytes - at < 36) return -1;
        size_t n = (size_t)le(tree + at + 32, 4);
        if (n > bytes - at - 36) return -1;
        size_t next = at + 36 + n;
        if (next > SIZE_MAX - 3) return -1;
        next = (next + 3) & ~(size_t)3;
        if (next > bytes) return -1;
        if (value && !value->data && name_is(tree + at, wanted)) {
            value->data = tree + at + 36;
            value->size = (uint32_t)n;
            value->after = next;
        }
        at = next;
    }
    out->first_child = at;
    return 0;
}

static int property(const unsigned char *tree, size_t bytes, size_t at,
                    const char *name, prop *value)
{
    node ignored;
    return parse(tree, bytes, at, name, &ignored, value);
}

/* Serialized pre-order traversal, also models SecureDTFindEntry's startingP.
 * On a match the published cursor is just past its name property; on failure
 * it is the end of the tree, because every node has been visited. */
static int find_arm_io(const unsigned char *tree, size_t bytes, size_t *found,
                       size_t *search_cursor)
{
    size_t at = 0, pending = 1;
    while (pending) {
        node n;
        prop p;
        if (parse(tree, bytes, at, "name", &n, &p) < 0) return -1;
        if (p.data && p.size >= 7 && !memcmp(p.data, "arm-io", 7)) {
            *found = at;
            *search_cursor = p.after;
            return 1;
        }
        --pending;
        if (n.children > SIZE_MAX - pending) return -1;
        pending += n.children;
        at = n.first_child;
        if (pending > (bytes - at) / 8) return -1;
    }
    *search_cursor = at;
    return 0;
}

static int skip_tree(const unsigned char *tree, size_t bytes, size_t *at)
{
    size_t pending = 1;
    while (pending) {
        node n;
        if (parse(tree, bytes, *at, NULL, &n, NULL) < 0) return -1;
        --pending;
        if (n.children > SIZE_MAX - pending) return -1;
        pending += n.children;
        *at = n.first_child;
        if (pending > (bytes - *at) / 8) return -1;
    }
    return 0;
}

static int frequency(const unsigned char *tree, size_t bytes, size_t cpu,
                     const char *name, unsigned char *clock, size_t offset)
{
    prop p;
    if (property(tree, bytes, cpu, name, &p) < 0) return -1;
    if (p.data) {
        size_t width = p.size == 8 ? 8 : 4;
        if (width > bytes - (size_t)(p.data - tree)) return -1;
        store(clock + offset, le(p.data, width));
    }
    return 0;
}

static int running(const prop *p)
{
    static const unsigned char text[] = "running";
    if (!p->data) return 0;
    /* strncmp stops at the first NUL, including for sizes exceeding eight. */
    for (size_t i = 0; i < p->size; ++i) {
        unsigned char c = i < sizeof(text) ? text[i] : 0;
        if (p->data[i] != c) return 0;
        if (!c) return 1;
    }
    return 1;
}

static uint64_t divide(uint64_t x, uint64_t y) { return y ? x / y : 0; }

int vm_boot_pe_clock(const unsigned char *tree, size_t bytes,
                     uint64_t tree_address, unsigned initialized,
                     uint64_t soc_address, unsigned char *soc,
                     unsigned char *clock, vm_boot_pe_clock_result *result)
{
    if (!tree || !soc || !clock || !result) return -1;
    memset(result, 0, sizeof(*result));
    if (!initialized) return 0;

    size_t arm_io = 0, cursor = 0;
    int found = find_arm_io(tree, bytes, &arm_io, &cursor);
    if (found < 0) return -1;
    store(soc, tree_address + cursor);
    if (!found) return 0;
    result->arm_io = tree_address + arm_io;
    if (!le(soc + 0x10, 8)) {
        prop type, ranges;
        if (property(tree, bytes, arm_io, "device_type", &type) < 0 ||
            property(tree, bytes, arm_io, "ranges", &ranges) < 0 ||
            !type.data || !ranges.data || ranges.size < 16) return -1;
        size_t available = bytes - (size_t)(type.data - tree), length = 0;
        while (length < available && type.data[length]) ++length;
        if (length == available) return -1;
        size_t copy = length < 31 ? length : 31;
        memcpy(soc + 0x18, type.data, copy);
        soc[0x18 + copy] = 0;
        store(soc + 0x10, soc_address + 0x18);
        store(soc + 0x38, le(ranges.data + 8, 8));
    }
    if (!le(soc + 0x38, 8)) return 0;

    memset(clock, 0, 0xc8);
    store(clock + 0x48, 24000000);
    store(clock, 100000000);
    store(clock + 8, 400000000);

    node root;
    if (parse(tree, bytes, 0, NULL, &root, NULL) < 0) return -1;
    size_t cpus = root.first_child;
    node cpus_node;
    unsigned child;
    for (child = 0; child < root.children; ++child) {
        prop name;
        if (parse(tree, bytes, cpus, "name", &cpus_node, &name) < 0) return -1;
        if (name.data && name.size >= 5 && !memcmp(name.data, "cpus", 5)) break;
        if (skip_tree(tree, bytes, &cpus) < 0) return -1;
    }
    if (child == root.children) return -1;
    size_t cpu = cpus_node.first_child;
    for (child = 0; child < cpus_node.children; ++child) {
        prop state;
        if (property(tree, bytes, cpu, "state", &state) < 0) return -1;
        if (running(&state)) {
            static const char *const names[] = {
                "timebase-frequency", "bus-frequency", "memory-frequency",
                "peripheral-frequency", "fixed-frequency", "clock-frequency"
            };
            static const size_t offsets[] = {0x48, 0x60, 0xa8, 0x90, 0xc0, 0x78};
            for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
                if (frequency(tree, bytes, cpu, names[i], clock, offsets[i]) < 0)
                    return -1;
            store(clock + 0x10, le(clock + 0x48, 8));
            static const size_t triples[] = {0x60, 0xa8, 0x90, 0x78};
            for (size_t i = 0; i < sizeof(triples) / sizeof(triples[0]); ++i) {
                size_t o = triples[i];
                store(clock + o + 8, le(clock + o, 8));
                store(clock + o + 16, le(clock + o, 8));
            }
            uint64_t bus = le(clock + 0x60, 8), core = le(clock + 0x78, 8);
            store(clock, bus < UINT32_MAX ? bus : UINT32_MAX);
            store(clock + 8, core < UINT32_MAX ? core : UINT32_MAX);
            ++result->running_cpus;
            result->last_running_cpu = tree_address + cpu;
            prop reg;
            if (property(tree, bytes, cpu, "reg", &reg) < 0) return -1;
            if (reg.data && reg.size >= 4) result->last_running_reg = le(reg.data, 4);
        }
        if (skip_tree(tree, bytes, &cpu) < 0) return -1;
    }
    uint64_t bus = le(clock, 8), core = le(clock + 8, 8);
    store(clock + 0x18, bus);
    store(clock + 0x20, 1);
    store(clock + 0x28, divide(2 * core, bus));
    store(clock + 0x30, 2);
    store(clock + 0x38, 1);
    store(clock + 0x40, divide(bus, le(clock + 0x10, 8)));
    return 1;
}
