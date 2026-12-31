/* APFS's common argument release after the early mount-open error diagnostic.
 * The diagnostic is external. Its explicit completion enables the original
 * free and epilogue under the recorded CPU-0 non-full cache conditions. */
#include "apfs_nx_vnode_open_reference.h"

typedef uint64_t u64;
struct frame { u64 pc, sp, x[31]; };
struct bus { read_memory read; write_memory write; void *context; };

#define K(offset) (UINT64_C(0xfffffe0000000000) + (offset))
#define DIAGNOSTIC K(0xa780054)
#define ACCOUNTING K(0xae14de0)
#define FREE_VIEW K(0x7f706c0)
#define METADATA K(0x79d3b18)
#define ZONES K(0xab60f40)
#define DATA_HEAP K(0x7ad5e60)

enum { REQUEST_BYTES = 0x144, SLOT_BYTES = 384 };

static int get(const struct bus *bus, u64 address, size_t width, u64 *out)
{
    unsigned char raw[8];
    if (!bus->read(bus->context, address, raw, width))
        return 0;
    *out = 0;
    for (size_t i = 0; i < width; ++i)
        *out |= (u64)raw[i] << (8 * i);
    return 1;
}

static int put(const struct bus *bus, u64 address, size_t width, u64 value)
{
    unsigned char raw[8];
    for (size_t i = 0; i < width; ++i)
        raw[i] = (unsigned char)(value >> (8 * i));
    return bus->write(bus->context, address, raw, width);
}

#define REQUIRE(test) do { if (!(test)) return 0; } while (0)
#define GET(address, width, target) REQUIRE(get(bus, (address), (width), &(target)))
#define PUT(address, width, value) REQUIRE(put(bus, (address), (width), (value)))

static int free_arguments(const struct bus *bus, u64 arguments)
{
    static const unsigned char zeros[SLOT_BYTES];
    u64 requested, view_stats, kind, table, metadata, zone, element_bytes;
    u64 stats, freed_bytes, cache, count, capacity, elements;

    GET(FREE_VIEW + 4, 4, requested);
    GET(FREE_VIEW + 8, 8, view_stats);
    GET(FREE_VIEW + 0x48, 4, kind);
    REQUIRE(requested == REQUEST_BYTES && !view_stats && kind == 0x6c);
    GET(METADATA, 8, table);
    GET(table + (u64)(uint32_t)(arguments >> 14) * 16, 2, metadata);
    zone = ZONES + (metadata & 0x3ff) * 192;
    GET(zone + 0x34, 2, element_bytes);
    REQUIRE(element_bytes == sizeof(zeros));
    GET(DATA_HEAP, 8, stats);
    GET(stats + 8, 8, freed_bytes);
    GET(zone + 0x40, 8, cache);
    GET(cache + 6, 2, count);
    GET(K(0x79d67b8), 2, capacity);
    REQUIRE(count < capacity);
    GET(cache + 16, 8, elements);

    REQUIRE(bus->write(bus->context, arguments, zeros, sizeof(zeros)));
    PUT(stats + 8, 8, freed_bytes + element_bytes);
    PUT(cache + 6, 2, count + 1);
    PUT(elements + count * 8, 8, arguments);
    return 1;
}

static int epilogue(const struct bus *bus, struct frame *f, uint32_t error)
{
    u64 saved_guard, cell, guard;
    GET(f->x[29] - 0x68, 8, saved_guard);
    GET(K(0x7f64ef8), 8, cell);
    GET(cell, 8, guard);
    REQUIRE(saved_guard == guard);

    u64 saved = f->sp + 0x810;
    GET(saved + 0x50, 8, f->x[29]);
    GET(saved + 0x58, 8, f->x[30]);
    for (unsigned reg = 20; reg <= 28; reg += 2) {
        saved = f->sp + 0x850 - (reg - 20) * 8;
        GET(saved, 8, f->x[reg]);
        GET(saved + 8, 8, f->x[reg - 1]);
    }
    f->x[0] = error;
    f->sp += 0x870;
    f->pc = f->x[30];
    return 1;
}

int apfs_nx_open_error_caller_reference(struct frame *f, uint32_t error,
    uint32_t diagnostic_completed, read_memory read, write_memory write, void *context)
{
    const struct bus state = {read, write, context};
    const struct bus *bus = &state;
    u64 stored_error, container, bytes;
    REQUIRE(f && read && write && f->pc == DIAGNOSTIC && diagnostic_completed <= 1);
    REQUIRE(error && (uint32_t)f->x[27] == error);
    if (!diagnostic_completed)
        return 1;

    /* The diagnostic cannot produce the mount errno. Its ABI preserves x27. */
    GET(f->sp + 0xdc, 4, stored_error);
    GET(f->sp + 0xd0, 8, container);
    REQUIRE(stored_error == error && !container && f->x[28] == ACCOUNTING);

    GET(f->x[28], 8, bytes);
    REQUIRE(bytes >= REQUEST_BYTES);
    PUT(f->x[28], 8, bytes - REQUEST_BYTES);
    REQUIRE(free_arguments(bus, f->x[19]));
    return epilogue(bus, f, error);
}
