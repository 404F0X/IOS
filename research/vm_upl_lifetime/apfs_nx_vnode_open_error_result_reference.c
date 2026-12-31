/* Ordinary APFS registration rollback after vnode_open returns an errno.
 * The untouched empty-list insertion and uncontended CPU-0 cache are the
 * archived software inputs. Stop before the outer APFS diagnostic call. */
#include "apfs_nx_vnode_open_reference.h"

typedef uint64_t u64;
struct frame { u64 pc, sp, x[31]; };
struct bus { read_memory read; write_memory write; void *context; };
#define K(offset) (UINT64_C(0xfffffe0000000000) + (offset))
#define LIST_LOCK K(0xae14950)
#define LIST_HEAD K(0xae14960)
#define COUNT_LOCK K(0xae14978)
#define DEVICE_COUNT K(0xae14990)
#define ACCOUNTING K(0xae14de0)
#define FREE_VIEW K(0x7f6c270)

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

static int mutex(const struct bus *bus, u64 cell, u64 token, int acquire)
{
    u64 lock, owner;
    GET(cell, 8, lock);
    GET(lock + 8, acquire ? 8 : 4, owner);
    REQUIRE(owner == (acquire ? 0 : token));
    PUT(lock + 8, acquire ? 8 : 4, acquire ? token : 0);
    return 1;
}

static int free_registered_node(const struct bus *bus, u64 thread, u64 node)
{
    /* The paired typed view publishes the same zone and accounting record.
     * This cache projection operates on the saved CPU-0 non-full magazine. */
    static const unsigned char empty_node[96];
    u64 zone, stats, size, cache, count, limit, magazine, freed, cpu, number;
    GET(FREE_VIEW, 8, zone);
    GET(FREE_VIEW + 8, 8, stats);
    GET(zone + 0x34, 2, size);
    REQUIRE(size == sizeof(empty_node));
    GET(thread + 0x1a0, 8, cpu);
    GET(cpu, 2, number);
    REQUIRE(number == 0);
    GET(zone + 0x40, 8, cache);
    GET(cache + 6, 2, count);
    GET(K(0x79d67b8), 2, limit);
    REQUIRE(count < limit);
    GET(cache + 16, 8, magazine);
    GET(stats + 8, 8, freed);
    REQUIRE(bus->write(bus->context, node, empty_node, sizeof(empty_node)));
    PUT(stats + 8, 8, freed + size);
    PUT(cache + 6, 2, count + 1);
    PUT(magazine + count * 8, 8, node);
    return 1;
}

static int restore(const struct bus *bus, struct frame *f, u64 size,
                   u64 guard_offset, unsigned high_register)
{
    u64 stack_guard, published_guard, address;
    GET(f->x[29] - guard_offset, 8, stack_guard);
    GET(K(0x7f64ef8), 8, address);
    GET(address, 8, published_guard);
    REQUIRE(stack_guard == published_guard);

    address = f->sp + size - 16;
    GET(address, 8, f->x[29]);
    GET(address + 8, 8, f->x[30]);
    for (unsigned reg = 20; reg <= high_register; reg += 2) {
        address -= 16;
        GET(address, 8, f->x[reg]);
        GET(address + 8, 8, f->x[reg - 1]);
    }
    f->sp += size;
    f->pc = f->x[30];
    return 1;
}

int apfs_nx_vnode_open_error_result_reference(struct frame *f, u64 thread,
    read_memory read, write_memory write, void *context)
{
    const struct bus memory = {read, write, context};
    const struct bus *bus = &memory;
    u64 slot, pending, token, count, head, flags, next, accounting;
    u64 node = f->x[25];
    uint32_t error = (uint32_t)f->x[0];
    REQUIRE(f->pc == K(0xa71c608) && error && node && read && write);
    GET(f->sp + 0xb0, 8, pending);
    REQUIRE(pending == 0);

    /* A71C608 holds the output pointer to the outer apfs_mount errno. */
    GET(f->sp + 0x58, 8, slot);
    PUT(slot, 4, error);

    GET(thread + 0x4a0, 4, token);
    REQUIRE(token);
    REQUIRE(mutex(bus, COUNT_LOCK, token, 1));
    GET(DEVICE_COUNT, 4, count);
    REQUIRE(count == 2);
    PUT(DEVICE_COUNT, 4, count - 1);
    REQUIRE(mutex(bus, COUNT_LOCK, token, 0));

    REQUIRE(mutex(bus, LIST_LOCK, token, 1));
    GET(node + 24, 4, flags);
    REQUIRE(flags == 0x40000000);
    PUT(node + 24, 4, flags & ~UINT64_C(0x40000000));
    GET(LIST_HEAD, 8, head);
    GET(node, 8, next);
    REQUIRE(head == node && next == 0);
    PUT(LIST_HEAD, 8, next);
    REQUIRE(free_registered_node(bus, thread, node));
    GET(ACCOUNTING, 8, accounting);
    PUT(ACCOUNTING, 8, accounting - 96);
    GET(f->sp + 0x88, 8, pending);
    REQUIRE(pending == 0);
    REQUIRE(mutex(bus, LIST_LOCK, token, 0));

    f->x[0] = pending;
    REQUIRE(restore(bus, f, 0x530, 0x60, 28));
    REQUIRE(f->pc == K(0xa782334));
    REQUIRE(restore(bus, f, 0xd0, 0x38, 24));
    REQUIRE(f->pc == K(0xa780864) && slot == f->sp + 0xdc);
    PUT(f->sp + 0xd0, 8, f->x[0]);

    GET(slot, 4, f->x[27]);
    PUT(f->sp + 0x10, 8, f->x[24] + 0x460);
    PUT(f->sp + 0x18, 8, f->x[27]);
    f->x[8] = K(0x7976d70);
    f->x[9] = 0x9f6;
    PUT(f->sp, 8, f->x[8]);
    PUT(f->sp + 8, 8, f->x[9]);
    f->x[0] = K(0x7976ff5);
    f->pc = K(0xa780054);
    return 1;
}
