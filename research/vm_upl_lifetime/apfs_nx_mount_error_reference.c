/* Readable controller for the observed APFS container_unload -> VFS return.
 *
 * The upstream XNU vnode_close result is consumed at its ABI. On this path
 * the first action is a diagnostic, independent of that result. The earlier
 * mount error stays in x27 until the outer epilogue copies it to x0.
 *
 * Only the original head-element case, uncontended locks and a non-full
 * CPU-0 magazine are modeled. A model stop is never a target errno. Register
 * projection: SP, PC, x19..x30, and ABI arguments/results at each handoff.
 * Diagnostics, private frames of nested calls and pointer authentication
 * are outside the projection. Kernel memory uses a disposable offline bus.
 */
#include "apfs_nx_vnode_open_reference.h"

typedef uint64_t u64;

struct frame { u64 pc, sp, x[31]; };

struct bus {
    read_memory read;
    write_memory write;
    void *context;
    u64 thread;
};

enum result { MATCHED_PATH, MISSING_DATA, OTHER_PATH };
enum { NODE_SIZE = 96, ZONE_SIZE = 192, PAGE_SHIFT = 14 };
#define K(n) (UINT64_C(0xfffffe0000000000) + (n))
#define LIST_LOCK K(0xae14950)
#define LIST_HEAD K(0xae14960)
#define COUNT_LOCK K(0xae14978)
#define DEVICE_COUNT K(0xae14990)
#define REQUESTED_BYTES K(0xae14de0)
#define FREE_VIEW K(0x7f6c2b0)
#define ZONES K(0xab60f40)
#define METADATA K(0x79d3b18)
#define CHECK(c) do { if (!(c)) return OTHER_PATH; } while (0)
#define TRY(call) do { int rc_ = (call); if (rc_) return rc_; } while (0)

static int read_le(struct bus *b, u64 address, size_t width, u64 *value)
{
    unsigned char bytes[8];
    if (width > sizeof(bytes) || !b->read(b->context, address, bytes, width))
        return MISSING_DATA;
    *value = 0;
    for (size_t i = 0; i < width; ++i)
        *value |= (u64)bytes[i] << (8 * i);
    return MATCHED_PATH;
}

static int write_le(struct bus *b, u64 address, size_t width, u64 value)
{
    unsigned char bytes[8];
    CHECK(width <= sizeof(bytes));
    for (size_t i = 0; i < width; ++i)
        bytes[i] = (unsigned char)(value >> (8 * i));
    return b->write(b->context, address, bytes, width) ? MATCHED_PATH : MISSING_DATA;
}

#define RD(address, width, dest) TRY(read_le(b, (address), (width), &(dest)))
#define WR(address, width, value) TRY(write_le(b, (address), (width), (value)))

static int mutex(struct bus *b, u64 cell, int acquire)
{
    u64 lock, token, owner;
    RD(cell, 8, lock);
    RD(b->thread + 0x4a0, 4, token);
    RD(lock + 8, acquire ? 8 : 4, owner);
    CHECK(token && owner == (acquire ? 0 : token));
    WR(lock + 8, acquire ? 8 : 4, acquire ? token : 0);
    return MATCHED_PATH;
}

/* The retained container cleanup returned without another owner. Reuse
 * the same two XNU operations as registration, in the caller's order. */
static int prepare_close(struct bus *b, struct frame *f)
{
    const u64 node = f->x[19];
    struct vnode_open_reference in = { .thread = b->thread };
    u64 flags, vnode;
    CHECK(f->x[21] == 0);
    RD(node + 16, 8, in.vnode);
    CHECK(apfs_nx_vnode_open_reference(CLEAR_MOUNTED, &in, b->read, b->write, b->context));
    RD(node + 27, 1, flags);
    CHECK(!(flags & 8));
    RD(node + 16, 8, vnode);
    CHECK(vnode == in.vnode);
    CHECK(apfs_nx_vnode_open_reference(GET_IO_REFERENCE, &in, b->read, b->write, b->context));
    RD(node + 16, 8, f->x[0]);
    RD(node + 24, 4, flags);
    f->x[1] = (flags & (1u << 25)) ? 3 : 1;
    f->x[2] = f->x[20];
    f->x[30] = K(0xa71be5c);
    f->pc = K(0x81a9740);
    return MATCHED_PATH;
}

/* The count and list have different locks. The list stays locked while
 * the head is out of the list but has not yet returned to the allocator. */
static int unlink_device(struct bus *b, struct frame *f)
{
    const u64 node = f->x[19];
    u64 count, flags, head, next;
    TRY(mutex(b, COUNT_LOCK, 1));
    RD(DEVICE_COUNT, 4, count);
    WR(DEVICE_COUNT, 4, (uint32_t)count - 1u);
    TRY(mutex(b, COUNT_LOCK, 0));
    TRY(mutex(b, LIST_LOCK, 1));
    RD(node + 24, 4, flags);
    CHECK(!(flags & (1u << 29)));
    WR(node + 24, 4, flags & ~(1u << 30));
    RD(LIST_HEAD, 8, head);
    CHECK(head == node);
    RD(node, 8, next);
    WR(LIST_HEAD, 8, next);
    f->x[20] = COUNT_LOCK & ~UINT64_C(0xfff);
    f->x[0] = FREE_VIEW;
    f->x[1] = node;
    f->x[30] = K(0xa71bf08);
    f->pc = K(0x85eced4);
    return MATCHED_PATH;
}

/* kfree_ext / zfree_ext, typed view and the observed 96-byte element.
 * Resolve the zone and its statistics from the inherited allocation.
 * The caller supplies the equivalent cold free-view binding. */
static int release_node(struct bus *b, const struct frame *f)
{
    const u64 node = f->x[1], view = f->x[0];
    const u64 meta_offset = (u64)(uint32_t)(node >> PAGE_SHIFT) * 16;
    u64 z, zone, id, kind, table, meta, size, stats, first, end, offset, magic;
    u64 depth, cpu, number, freed, cache, count, capacity, slots;
    RD(view, 8, z);
    RD(view, 8, zone);
    CHECK(z == zone && zone >= ZONES && (zone - ZONES) % ZONE_SIZE == 0);
    id = (zone - ZONES) / ZONE_SIZE;
    RD(K(0x79d69a8) + id * 4, 4, kind);
    RD(METADATA, 8, table);
    RD(table + meta_offset, 2, meta);
    CHECK((kind & 0x300) == 0x100 && (meta & 0x3ff) == id);
    RD(zone + 0x34, 2, size);
    RD(view + 8, 8, stats);
    CHECK(size == NODE_SIZE && stats);
    for (u64 i = 0; i < size; i += 8)
        WR(node + i, 8, 0);

    RD(METADATA, 8, table);
    RD(K(0x79d3ab0), 8, first);
    RD(K(0x79d3ab8), 8, end);
    CHECK(first <= node && node < end);
    RD(table + meta_offset, 2, meta);
    CHECK((meta & 0x3ff) == id && (meta & 0xf000) != 0xe000);
    RD(zone + 0x36, 2, offset);
    RD(zone + 0x30, 4, magic);
    CHECK((uint32_t)(magic * ((node & 0x3fff) - offset)) < magic);

    RD(b->thread + 0x1a8, 4, depth);
    WR(b->thread + 0x1a8, 4, depth + 1);
    RD(b->thread + 0x1a0, 8, cpu);
    RD(cpu, 2, number);
    CHECK(number == 0);
    RD(stats + 8, 8, freed);
    WR(stats + 8, 8, freed + size);
    RD(zone + 0x40, 8, cache);
    RD(cache + 6, 2, count);
    RD(K(0x79d67b8), 2, capacity);
    CHECK(count < capacity);
    RD(cache + 16, 8, slots);
    WR(cache + 6, 2, count + 1);
    WR(slots + count * 8, 8, node);
    RD(b->thread + 0x1a8, 4, depth);
    WR(b->thread + 0x1a8, 4, depth - 1);
    return MATCHED_PATH;
}

static int restore(struct bus *b, struct frame *f, unsigned last, u64 stack_size,
                   u64 cookie_offset)
{
    u64 saved, cell, cookie;
    RD(f->x[29] - cookie_offset, 8, saved);
    RD(K(0x7f64ef8), 8, cell);
    RD(cell, 8, cookie);
    CHECK(cookie == saved);
    u64 p = f->sp + stack_size - 16;
    RD(p, 8, f->x[29]);
    RD(p + 8, 8, f->x[30]);
    for (unsigned n = 20; n <= last; n += 2) {
        p -= 16;
        RD(p, 8, f->x[n]);
        RD(p + 8, 8, f->x[n - 1]);
    }
    f->sp += stack_size;
    f->pc = f->x[30];
    return MATCHED_PATH;
}

/* Advance exactly one retained boundary. An absent driver result has no
 * vnode_close return frame and cannot enter this controller. */
int apfs_nx_mount_error_step(struct frame *f, u64 thread, read_memory read,
                             write_memory write, void *context)
{
    struct bus bus = { read, write, context, thread };
    struct bus *b = &bus;
    CHECK(f && read && write);
    switch (f->pc) {
    case K(0xa71bdec):
        return prepare_close(b, f);
    case K(0xa71be5c):
        return unlink_device(b, f);
    case K(0x85eced4): {
        u64 bytes;
        CHECK(f->x[0] == FREE_VIEW && f->x[1] == f->x[19]);
        TRY(release_node(b, f));
        RD(REQUESTED_BYTES, 8, bytes);
        WR(REQUESTED_BYTES, 8, bytes - NODE_SIZE);
        TRY(mutex(b, LIST_LOCK, 0));
        return restore(b, f, 24, 0xa0, 0x38);
    }
    case K(0xa781abc): {
        /* x27 is restored by the caller's frame. Capture it before that. */
        u64 mount_error = f->x[27];
        TRY(restore(b, f, 28, 0x870, 0x68));
        f->x[0] = mount_error;
        return MATCHED_PATH;
    }
    default:
        return OTHER_PATH;
    }
}
