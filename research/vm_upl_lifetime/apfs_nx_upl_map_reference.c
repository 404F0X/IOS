/* Readable 21G93 ordinary single-page vm_map_create_upl model.
 *
 * This is a data-structure implementation, not an instruction translator.
 * Addresses and storage belong to the caller.  It covers an uncontended map
 * reader, an empty tree or one ordinary resident entry, and stops before
 * vm_object_iopl_request.  The empty-tree path also models IOKit's zero-block
 * MixedData rollback.  It neither creates a UPL nor wires a physical page.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef int (*upl_read)(void *, uint64_t, void *, size_t);
typedef int (*upl_write)(void *, uint64_t, const void *, size_t);
typedef void (*upl_event)(void *, unsigned, const uint64_t *);

struct upl_map_input {
    uint64_t arguments[8];
    uint64_t descriptor, thread, pointer_base;
    uint64_t kernel_object, compressor_object, special_lock_object;
};

struct upl_map_output {
    uint64_t root, entry, object, offset, size, flags;
    uint32_t found, map_return, prepare_return, phase_count;
};

struct model {
    upl_read read;
    upl_write write;
    upl_event event;
    void *context;
    const struct upl_map_input *in;
    struct upl_map_output out;
};

enum { READER = 1, FOUND = 2, OBJECT_REQUEST = 3, MISS = 4, UNWIND = 5 };
enum { MODEL_MEMORY = 14, MODEL_SCOPE = 95 };

static int get(struct model *m, uint64_t address, size_t n, uint64_t *v)
{
    unsigned char b[8];
    size_t i;
    if (n > sizeof b || !m->read(m->context, address, b, n)) return MODEL_MEMORY;
    *v = 0;
    for (i = 0; i < n; ++i) *v |= (uint64_t)b[i] << (8*i);
    return 0;
}

static int put(struct model *m, uint64_t address, size_t n, uint64_t v)
{
    unsigned char b[8];
    size_t i;
    for (i = 0; i < n; ++i) b[i] = (unsigned char)(v >> (8*i));
    return m->write(m->context, address, b, n) ? 0 : MODEL_MEMORY;
}

#define GET(a,n,v) do { int e = get(m,(a),(n),&(v)); if (e) return e; } while (0)
#define PUT(a,n,v) do { int e = put(m,(a),(n),(v)); if (e) return e; } while (0)
#define REQUIRE(c) do { if (!(c)) return MODEL_SCOPE; } while (0)

static void emit(struct model *m, unsigned phase, const uint64_t *args)
{
    ++m->out.phase_count;
    m->event(m->context, phase, args);
}

/* Uncontended lck_rw fast paths; the word is at lock+8.  Bit 22 enables
 * per-thread RW accounting.  The object lock has it clear in this input. */
static int map_lock_shared(struct model *m, uint64_t map)
{
    uint64_t state, count;
    GET(map+8, 4, state);
    REQUIRE(!(state & 0xd0000) && (state & 0xffff) != 0xffff);
    if (state & 0x400000) {
        GET(m->in->thread+0x204, 4, count);
        PUT(m->in->thread+0x204, 4, count+1);
    }
    PUT(map+8, 4, state+1);
    return 0;
}

static int map_unlock_shared(struct model *m, uint64_t map)
{
    uint64_t state, count;
    GET(map+8, 4, state);
    REQUIRE((state & 0xffff) && !(state & 0x300000));
    PUT(map+8, 4, state-1);
    if (state & 0x400000) {
        GET(m->in->thread+0x204, 4, count);
        REQUIRE(count != 0);
        PUT(m->in->thread+0x204, 4, count-1);
    }
    return 0;
}

static int object_lock_exclusive(struct model *m, uint64_t object)
{
    uint64_t state, preemption, owner;
    REQUIRE(object != m->in->special_lock_object);
    GET(object+0x10, 4, state);
    GET(m->in->thread+0x1a8, 4, preemption);
    REQUIRE(!(state & 0x4dffff) && preemption != 0);
    PUT(object+0x10, 4, state | 0x80000);
    GET(m->in->thread+0x4a0, 4, owner);
    PUT(object+0x14, 4, owner);
    return 0;
}

static int object_unlock_exclusive(struct model *m, uint64_t object)
{
    uint64_t state;
    GET(object+0x10, 4, state);
    REQUIRE((state & 0x80000) && !(state & 0x77ffff));
    PUT(object+0x14, 4, 0);
    PUT(object+0x10, 4, state & ~UINT64_C(0x80000));
    return 0;
}

/* vm_map_lookup_entry: this scope has no children or predecessor entry.
 * The map stores an embedded RB node, 0x20 bytes into its vm_map_entry. */
static int lookup(struct model *m, uint64_t map, uint64_t va)
{
    uint64_t start, end, left, right;
    GET(map+0x38, 8, m->out.root);
    if (!m->out.root) return 0;
    GET(m->out.root, 8, left);
    GET(m->out.root+8, 8, right);
    REQUIRE(!left && !right);
    m->out.entry = m->out.root-0x20;
    GET(m->out.entry+0x10, 8, start);
    GET(m->out.entry+0x18, 8, end);
    m->out.found = start <= va && va < end;
    REQUIRE(m->out.found); /* nonempty misses need predecessor semantics */
    REQUIRE(end-va >= m->out.size);
    return 0;
}

static int rollback_empty(struct model *m)
{
    uint64_t mixed, data, length, capacity, page_count, args[8] = {0};
    GET(m->in->descriptor+0x90, 8, mixed);
    GET(mixed+0x10, 8, data);
    GET(mixed+0x18, 8, length);
    GET(mixed+0x20, 8, capacity);
    REQUIRE(data && capacity >= 48);
    GET(data+0x28, 4, page_count);
    /* No existing 40-byte ioPLBlock needs releasing in this ordinary case. */
    REQUIRE(length == 48+8*page_count);
    PUT(mixed+0x18, 8, 48);
    m->out.prepare_return = UINT32_C(0xe00002de);
    args[0] = m->out.prepare_return;
    emit(m, UNWIND, args);
    return 0;
}

static int run(struct model *m)
{
    const uint64_t *a = m->in->arguments;
    uint64_t map = a[0], va = a[1], args[8] = {0};
    uint64_t packed, entry_flags, object_flags, start, offset, shift, refs, strategy;
    int e;
    GET(a[2], 4, m->out.size);
    GET(a[6], 8, m->out.flags);
    /* Ordinary 4 KiB external page-list request with no special UPL options. */
    REQUIRE(m->out.size == 4096 && m->out.flags == 0x1401);
    GET(map+0x34, 2, shift);
    REQUIRE(shift == 14 && !(va & ((UINT64_C(1)<<shift)-1)));
    e = map_lock_shared(m, map); if (e) return e;
    args[0] = map; args[1] = va;
    emit(m, READER, args);
    e = lookup(m, map, va); if (e) return e;
    if (!m->out.found) {
        e = map_unlock_shared(m, map); if (e) return e;
        m->out.map_return = 5; /* KERN_FAILURE, before IOKit translates it. */
        memset(args, 0, sizeof args); args[0] = m->out.map_return;
        emit(m, MISS, args);
        return rollback_empty(m);
    }
    GET(m->out.entry+0x38, 8, packed);
    GET(m->out.entry+0x48, 4, entry_flags);
    REQUIRE(!(packed & 2) && !(entry_flags & UINT64_C(0x80000240)));
    REQUIRE(packed >> 32);
    m->out.object = m->in->pointer_base | ((packed >> 26) & UINT64_C(0x3fffffffc0));
    GET(m->out.object+0x7c, 4, object_flags);
    REQUIRE(!(object_flags & 0x1000000)); /* ordinary, not physically contiguous */
    PUT(a[6], 8, (object_flags >> 12) & 1); /* returned memory type */
    GET(m->out.entry+0x40, 8, offset);
    GET(m->out.entry+0x10, 8, start);
    m->out.offset = va-start+(offset & ~UINT64_C(4095));
    memset(args, 0, sizeof args); args[0] = m->out.object;
    emit(m, FOUND, args);
    e = object_lock_exclusive(m, m->out.object); if (e) return e;
    if (!(object_flags & 0x100000) && m->out.object != m->in->kernel_object &&
        m->out.object != m->in->compressor_object) {
        object_flags |= 0x100000; /* true_share */
        PUT(m->out.object+0x7c, 4, object_flags);
        GET(m->out.object+0x70, 4, strategy);
        REQUIRE(strategy != 4); /* strategy conversion is outside this input */
    }
    GET(m->out.object+0x28, 4, refs);
    REQUIRE(refs && refs != UINT32_MAX);
    PUT(m->out.object+0x28, 4, refs+1);
    e = object_unlock_exclusive(m, m->out.object); if (e) return e;
    e = map_unlock_shared(m, map); if (e) return e;
    PUT(a[2], 4, m->out.size);
    memcpy(args, a, sizeof args);
    args[0] = m->out.object; args[1] = m->out.offset;
    args[2] = m->out.size; args[6] = m->out.flags;
    emit(m, OBJECT_REQUEST, args);
    return 0;
}

int apfs_nx_upl_map_reference(const struct upl_map_input *in, upl_read read,
    upl_write write, upl_event event, void *context, struct upl_map_output *out)
{
    struct model m;
    int e;
    if (!in || !read || !write || !event || !out) return MODEL_SCOPE;
    memset(&m, 0, sizeof m);
    m.in = in; m.read = read; m.write = write; m.event = event; m.context = context;
    e = run(&m);
    if (!e) *out = m.out;
    return e;
}
