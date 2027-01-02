/*
 * XNU vnode_close -> vn_close -> spec_close for the recorded, unaliased
 * block-device vnode. Object offsets follow the 21G93/21G101 replay.
 * The driver call is a boundary. A null result pointer leaves it in flight.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    VNODE_FREELIST_PREV = 0x18, VNODE_FLAG = 0x54, VNODE_LFLAG = 0x58,
    VNODE_KUSECOUNT = 0x5c, VNODE_USECOUNT = 0x60, VNODE_IOCOUNT = 0x64,
    VNODE_TYPE = 0x70, VNODE_TAG = 0x72, VNODE_SPECINFO = 0x78,
    VNODE_CLEAN_BUFFERS = 0x80, VNODE_DIRTY_BUFFERS = 0x88,
    VNODE_NUMOUTPUT = 0xac, VNODE_WRITECOUNT = 0xb0, VNODE_OPS = 0xd0,
    SPEC_FLAGS = 0x10, SPEC_RDEV = 0x18, SPEC_OPENCOUNT = 0x1c,
    CONTEXT_THREAD = 0, THREAD_RO = 0x3e0, THREAD_RO_PROC = 0x18,
    CACHE_ALLOC_COUNT = 4, CACHE_FREE_COUNT = 6,
    CACHE_ALLOC_ELEMENTS = 8, CACHE_FREE_ELEMENTS = 16,
    ZONE_CACHE = 0x40, LOCK_SLOT_SIZE = 48,
    BDEVSW_STRIDE = 0x38, BDEVSW_CLOSE = 8,
    VBLK = 3, FREAD = 1, FWRITE = 2, S_IFBLK = 0x6000,
    SI_MOUNTEDON = 1, SI_ALIASED = 2,
    VL_TERMINATE = 4, VL_DEAD = 0x10, VL_MARKTERM = 0x20, VL_NEEDINACTIVE = 0x80,
    VNOCACHE_DATA = 0x400, VRAOFF = 0x2000, VOPENEVT = 0x800000,
    VLIST_NONE = 0xdeadb,
};

enum close_phase {
    SPEC_ENTRY = 1,
    FIRST_LOCKED,
    FIRST_UNLOCKED,
    BUFFERS_INVALIDATED,
    ROUTE_SELECTED,
    DRIVER_ENTERED,
    VNODE_INACTIVE,
    VNODE_RETURNED,
};

struct close_input {
    uint64_t vnode, flags, context, thread;
    uint64_t close_desc, inactive_desc, kernproc_cell;
    uint64_t devsw_head, devsw_view, bdevsw;
};

struct close_output {
    uint64_t spec_close, inactive, driver, driver_args[4];
    uint64_t flush_result;
    int32_t result;
    uint32_t returned;
};

typedef int (*read_memory)(void *, uint64_t, void *, size_t);
typedef int (*write_memory)(void *, uint64_t, const void *, size_t);
typedef void (*phase_event)(void *, unsigned);

struct model {
    const struct close_input *in;
    struct close_output *out;
    read_memory read;
    write_memory write;
    phase_event event;
    void *context;
    bool missing_memory;
};

static uint64_t load(struct model *m, uint64_t address, size_t size)
{
    uint8_t bytes[8];
    uint64_t value = 0;

    if (!m->read(m->context, address, bytes, size)) {
        m->missing_memory = true;
        return 0;
    }
    for (size_t i = 0; i < size; i++) {
        value |= (uint64_t)bytes[i] << (8 * i);
    }
    return value;
}

static void store(struct model *m, uint64_t address, size_t size, uint64_t value)
{
    uint8_t bytes[8];

    for (size_t i = 0; i < size; i++) {
        bytes[i] = (uint8_t)(value >> (8 * i));
    }
    if (!m->write(m->context, address, bytes, size)) {
        m->missing_memory = true;
    }
}

static uint64_t vnode_operation(struct model *m, uint64_t descriptor)
{
    uint64_t vector = load(m, m->in->vnode + VNODE_OPS, 8);
    uint64_t ordinal = load(m, descriptor, 4);

    return load(m, vector + ordinal * 8, 8);
}

/* Uncontended devsw_lock using the saved empty TAILQ and per-CPU cache. */
static bool devsw_lock(struct model *m, uint64_t cache, uint64_t dev)
{
    uint64_t head = m->in->devsw_head;
    uint64_t count = load(m, cache + CACHE_ALLOC_COUNT, 2);
    uint64_t elements = load(m, cache + CACHE_ALLOC_ELEMENTS, 8);
    uint8_t empty_slot[LOCK_SLOT_SIZE] = {0};

    if (!count || load(m, head, 8) || load(m, head + 8, 8) != head) {
        return false;
    }
    uint64_t cell = elements + (count - 1) * 8;
    uint64_t lock = load(m, cell, 8);
    if (!lock || !m->write(m->context, lock, empty_slot, sizeof(empty_slot))) {
        return false;
    }
    store(m, cache + CACHE_ALLOC_COUNT, 2, count - 1);
    store(m, cell, 8, 0);

    /* dl_list.tqe_next and dl_waiters are zero from Z_ZERO. */
    store(m, lock + 8, 8, head);
    store(m, lock + 16, 8, m->in->thread);
    store(m, lock + 24, 4, dev);
    store(m, lock + 28, 4, S_IFBLK);
    store(m, head, 8, lock);
    store(m, head + 8, 8, lock);
    return !m->missing_memory;
}

static bool devsw_unlock(struct model *m, uint64_t cache, uint64_t dev)
{
    uint64_t head = m->in->devsw_head;
    uint64_t lock = load(m, head, 8);
    uint8_t empty_slot[LOCK_SLOT_SIZE] = {0};

    if (!lock || load(m, head + 8, 8) != lock ||
        load(m, lock, 8) || load(m, lock + 8, 8) != head ||
        load(m, lock + 16, 8) != m->in->thread ||
        load(m, lock + 24, 4) != dev || load(m, lock + 28, 4) != S_IFBLK ||
        load(m, lock + 32, 4)) {
        return false;
    }
    store(m, head, 8, 0);
    store(m, head + 8, 8, head);
    if (!m->write(m->context, lock, empty_slot, sizeof(empty_slot))) {
        return false;
    }

    uint64_t count = load(m, cache + CACHE_FREE_COUNT, 2);
    uint64_t elements = load(m, cache + CACHE_FREE_ELEMENTS, 8);
    store(m, elements + count * 8, 8, lock);
    store(m, cache + CACHE_FREE_COUNT, 2, count + 1);
    return !m->missing_memory;
}

static uint64_t thread_proc(struct model *m, uint64_t thread)
{
    uint64_t thread_ro = load(m, thread + THREAD_RO, 8);
    return load(m, thread_ro + THREAD_RO_PROC, 8);
}

static uint64_t vfs_context_proc(struct model *m)
{
    uint64_t thread = load(m, m->in->context + CONTEXT_THREAD, 8);
    uint64_t proc = thread ? thread_proc(m, thread) : 0;

    if (!proc) {
        proc = thread_proc(m, m->in->thread);
    }
    return proc ? proc : load(m, m->in->kernproc_cell, 8);
}

/* vnode_rele_ext runs before VNOP_CLOSE on the recorded special device. */
static bool vn_close_release(struct model *m)
{
    uint64_t vp = m->in->vnode;
    uint64_t usecount = load(m, vp + VNODE_USECOUNT, 4);
    uint64_t writecount = load(m, vp + VNODE_WRITECOUNT, 4);

    if (usecount != 1 || writecount != 1 ||
        load(m, vp + VNODE_IOCOUNT, 4) != 1 || load(m, vp + VNODE_KUSECOUNT, 4)) {
        return false;
    }

    uint64_t lflags = load(m, vp + VNODE_LFLAG, 2);
    uint64_t flags = load(m, vp + VNODE_FLAG, 4);
    store(m, vp + VNODE_USECOUNT, 4, usecount - 1);
    store(m, vp + VNODE_WRITECOUNT, 4, writecount - 1);
    store(m, vp + VNODE_LFLAG, 2, lflags | VL_NEEDINACTIVE);
    store(m, vp + VNODE_FLAG, 4, flags & ~(uint64_t)(VNOCACHE_DATA | VRAOFF | VOPENEVT));
    return !m->missing_memory;
}

static bool vnode_put(struct model *m)
{
    uint64_t vp = m->in->vnode;
    uint64_t lflags = load(m, vp + VNODE_LFLAG, 2);
    uint64_t iocount = load(m, vp + VNODE_IOCOUNT, 4);

    if (iocount != 1 || load(m, vp + VNODE_USECOUNT, 4) ||
        !(lflags & VL_NEEDINACTIVE) || (lflags & (VL_DEAD | VL_MARKTERM | VL_TERMINATE)) ||
        load(m, vp + VNODE_FREELIST_PREV, 8) == VLIST_NONE) {
        return false;
    }

    /* The recorded VNOP_INACTIVE has no effect on this vnode's counts. */
    store(m, vp + VNODE_LFLAG, 2, lflags & ~(uint64_t)VL_NEEDINACTIVE);
    m->out->inactive = vnode_operation(m, m->in->inactive_desc);
    if (!m->out->inactive || m->missing_memory) {
        return false;
    }
    m->event(m->context, VNODE_INACTIVE);
    store(m, vp + VNODE_IOCOUNT, 4, iocount - 1);
    return !m->missing_memory;
}

static bool spec_close(struct model *m, const int32_t *driver_result)
{
    uint64_t vp = m->in->vnode;
    uint64_t spec = load(m, vp + VNODE_SPECINFO, 8);
    uint64_t dev = load(m, spec + SPEC_RDEV, 4);
    uint64_t proc = vfs_context_proc(m);
    uint64_t zone = load(m, m->in->devsw_view, 8);
    uint64_t cache = load(m, zone + ZONE_CACHE, 8);

    if (!proc || (load(m, spec + SPEC_FLAGS, 8) & (SI_MOUNTEDON | SI_ALIASED)) ||
        !devsw_lock(m, cache, dev)) {
        return false;
    }
    m->event(m->context, FIRST_LOCKED);

    /* vcount(vp) reads si_opencount directly for the unaliased vnode. */
    if (load(m, spec + SPEC_OPENCOUNT, 4) != 1 || !devsw_unlock(m, cache, dev)) {
        return false;
    }
    m->event(m->context, FIRST_UNLOCKED);

    /* spec_fsync_internal(MNT_WAIT), then buf_invalidateblks(BUF_WRITE_DATA). */
    if (load(m, vp + VNODE_DIRTY_BUFFERS, 8) ||
        load(m, vp + VNODE_NUMOUTPUT, 4) ||
        load(m, vp + VNODE_CLEAN_BUFFERS, 8) || m->missing_memory) {
        return false;
    }
    m->out->flush_result = 0;
    m->event(m->context, BUFFERS_INVALIDATED);

    if (!devsw_lock(m, cache, dev)) {
        return false;
    }
    uint64_t opencount = load(m, spec + SPEC_OPENCOUNT, 4);
    if (opencount != 1) {
        return false;
    }
    store(m, spec + SPEC_OPENCOUNT, 4, opencount - 1);
    m->event(m->context, ROUTE_SELECTED);

    uint64_t major = dev >> 24;
    m->out->driver = load(m, m->in->bdevsw + major * BDEVSW_STRIDE + BDEVSW_CLOSE, 8);
    if (!m->out->driver || m->missing_memory) {
        return false;
    }
    m->out->driver_args[0] = dev;
    m->out->driver_args[1] = m->in->flags;
    m->out->driver_args[2] = S_IFBLK;
    m->out->driver_args[3] = proc;
    m->event(m->context, DRIVER_ENTERED);
    if (!driver_result) {
        return true;
    }

    m->out->result = *driver_result;
    return devsw_unlock(m, cache, dev);
}

/* A zero model status means supported state; out->returned guards the errno. */
int apfs_nx_spec_close_reference(const struct close_input *in,
    const int32_t *driver_result, read_memory read, write_memory write,
    phase_event event, void *context, struct close_output *out)
{
    struct model m = {in, out, read, write, event, context, false};
    *out = (struct close_output){0};

    if (!in->context || in->flags != (FREAD | FWRITE) ||
        load(&m, in->vnode + VNODE_TYPE, 2) != VBLK ||
        load(&m, in->vnode + VNODE_TAG, 2) || !vn_close_release(&m)) {
        return 1;
    }
    out->spec_close = vnode_operation(&m, in->close_desc);
    if (!out->spec_close || m.missing_memory) {
        return 1;
    }
    event(context, SPEC_ENTRY);

    if (!spec_close(&m, driver_result)) {
        return 1;
    }
    if (driver_result) {
        if (!vnode_put(&m)) {
            return 1;
        }
        out->returned = true;
        event(context, VNODE_RETURNED);
    }
    return 0;
}

/* Ordinary VBLK d_open error path. Reuse the same object and uncontended
 * device-queue operations as spec_close. The caller supplies the registered
 * driver outcome separately. No operation vector or driver is called here. */
struct open_dispatch {
    uint64_t descriptor, vnode;
    uint32_t mode, padding;
    uint64_t context;
    uint64_t spec_open, driver_slot, driver_args[4];
};

int apfs_nx_spec_open_begin(const struct close_input *in, uint64_t descriptor,
    read_memory read, write_memory write, void *context, struct open_dispatch *out)
{
    struct model m = {in, NULL, read, write, NULL, context, false};
    *out = (struct open_dispatch){.descriptor = descriptor, .vnode = in->vnode,
                                 .mode = (uint32_t)in->flags, .context = in->context};
    out->spec_open = vnode_operation(&m, descriptor);
    uint64_t spec = load(&m, in->vnode + VNODE_SPECINFO, 8);
    uint64_t dev = load(&m, spec + SPEC_RDEV, 4);
    uint64_t proc = vfs_context_proc(&m);
    uint64_t zone = load(&m, in->devsw_view, 8);
    uint64_t cache = load(&m, zone + ZONE_CACHE, 8);
    if (!out->spec_open || !proc || m.missing_memory ||
        load(&m, in->vnode + VNODE_TYPE, 2) != VBLK ||
        !devsw_lock(&m, cache, dev))
        return 1;
    out->driver_slot = in->bdevsw + (dev >> 24) * BDEVSW_STRIDE;
    out->driver_args[0] = dev;
    out->driver_args[1] = out->mode;
    out->driver_args[2] = S_IFBLK;
    out->driver_args[3] = proc;
    return 0;
}

int apfs_nx_spec_open_reject(const struct close_input *in, const struct open_dispatch *call,
    int32_t driver_error, read_memory read, write_memory write, void *context, int32_t *result)
{
    /* 81E0CEC preserves the error until the device unlock has completed. */
    struct model m = {in, NULL, read, write, NULL, context, false};
    uint64_t zone = load(&m, in->devsw_view, 8);
    uint64_t cache = load(&m, zone + ZONE_CACHE, 8);
    if (driver_error <= 0 || call->vnode != in->vnode || m.missing_memory ||
        !devsw_unlock(&m, cache, call->driver_args[0]))
        return 1;
    *result = driver_error;
    return 0;
}
