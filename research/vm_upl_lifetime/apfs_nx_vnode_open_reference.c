/* APFS device registration: the recorded live block vnode path.
 * 21G93/21G101 shared code, with serialized uncontended spin locks and
 * the ordinary per-CPU zone cache. vfs_subr.c in XNU 10063.141.1 explains
 * the reference operations; the saved kernel words give the offsets.
 *
 * Path resolution, vn_open and d_open results are caller inputs. The
 * specfs open-count tail is a separate call, as in the saved experiment.
 * Each function returns 1 on completion and 0 outside the model's domain
 * or on a backing failure. The bus belongs to a disposable offline run.
 */
#include "apfs_nx_vnode_open_internal.h"

static int vnode_unlock(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    uint64_t token, owner, depth;
    READ(in->thread + T_MUTEX_TOKEN, 4, token);
    READ(in->vnode + V_LOCK, 4, owner);
    REQUIRE(owner == (token | SPIN_OWNER_BITS));
    /* The owner's spin bits make the plain owner CAS fail. The saved
     * engine records that CAS as writing the unchanged word. */
    WRITE(in->vnode + V_LOCK, 4, owner);
    READ(in->thread + T_MUTEX_TOKEN, 4, token);
    READ(in->vnode + V_LOCK, 4, owner);
    REQUIRE(owner == (token | SPIN_OWNER_BITS));
    WRITE(in->vnode + V_LOCK, 4, 0);
    READ(in->thread + T_PREEMPTION, 4, depth);
    REQUIRE(depth > 1);
    WRITE(in->thread + T_PREEMPTION, 4, depth - 1);
    return 1;
}

static int vnode_getwithref(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    const uint64_t vp = in->vnode;
    uint64_t flags, references, io;
    REQUIRE(vnode_lock_spin(bus, in));
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_SUSPENDED | VL_DRAIN | VL_TERMINATE)));
    READ(vp + V_REFERENCES, 1, references);
    references = (uint8_t)(references + 1);
    WRITE(vp + V_REFERENCES, 1, references);
    REQUIRE(references < 25);
    READ(vp + V_FLAG + 3, 1, flags);
    REQUIRE(!(flags & 4) || references < 6);
    READ(vp + V_IOCOUNT, 4, io);
    REQUIRE(io < INT32_MAX);
    WRITE(vp + V_IOCOUNT, 4, io + 1);
    return vnode_unlock(bus, in);
}

static int vnode_ref_ext(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    const uint64_t vp = in->vnode;
    uint64_t io, use, flags, type, writes;
    REQUIRE(!(in->fmode & O_EVTONLY) && vnode_lock_spin(bus, in));
    READ(vp + V_IOCOUNT, 4, io);
    REQUIRE(io && io <= INT32_MAX);
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_DRAIN | VL_TERMINATE | VL_DEAD)));
    READ(vp + V_USECOUNT, 4, use);
    REQUIRE(use < INT32_MAX);
    WRITE(vp + V_USECOUNT, 4, use + 1);
    if (in->fmode & FWRITE) {
        READ(vp + V_WRITECOUNT, 4, writes);
        REQUIRE(writes < INT32_MAX);
        WRITE(vp + V_WRITECOUNT, 4, writes + 1);
    }
    READ(vp + V_FLAG, 4, flags);
    REQUIRE(!(flags & VRAGE));
    READ(vp + V_USECOUNT, 4, use);
    if (use == 1) {
        READ(vp + V_TYPE, 2, type);
        REQUIRE(type != VREG);
    }
    return vnode_unlock(bus, in);
}

static int vnode_put(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    const uint64_t vp = in->vnode;
    uint64_t hold, io, use, flags, level;
    REQUIRE(vnode_lock_spin(bus, in));
    READ(vp + V_HOLDCOUNT, 4, hold);
    REQUIRE(hold < INT32_MAX);
    WRITE(vp + V_HOLDCOUNT, 4, hold + 1);

    REQUIRE(vfs_context_current(bus, in->thread));
    READ(vp + V_IOCOUNT, 4, io);
    REQUIRE(io && io <= INT32_MAX);
    READ(vp + V_USECOUNT, 4, use);
    REQUIRE((use && use <= INT32_MAX) || io > 1);
    WRITE(vp + V_IOCOUNT, 4, io - 1);
    READ(vp + V_LFLAG, 2, flags);
    REQUIRE(!(flags & (VL_DRAIN | VL_SUSPENDED)) || io > 2);

    READ(vp + V_HOLDCOUNT, 4, hold);
    REQUIRE(hold && hold <= INT32_MAX);
    WRITE(vp + V_HOLDCOUNT, 4, hold - 1);
    READ(K(0xabed448), 4, level);
    REQUIRE(!level || hold > 1);
    return vnode_unlock(bus, in);
}

/* The typed free zeros the element then enqueues it on the current CPU's
 * free magazine, charging the typed view's freed-byte counter. */
static int free_cached_open_allocation(const struct memory_bus *bus,
    uint64_t thread, uint64_t view, uint64_t element)
{
    uint64_t zone, config, meta, metadata, size, stats, lower, upper;
    uint64_t base, divisor, depth, cpu, cpu_id, freed, cache, count, limit, magazine;
    static const unsigned char zeros[464];

    READ(view, 8, zone);
    REQUIRE(zone >= ZONE_ARRAY && (zone - ZONE_ARRAY) % 0xc0 == 0);
    READ(K(0x79d69a8) + (zone - ZONE_ARRAY) / 0xc0 * 4, 4, config);
    READ(ZONE_META_TABLE, 8, meta);
    READ(meta + zone_metadata_index(element), 2, metadata);
    REQUIRE((config & 0x300) == 0x100);
    REQUIRE(ZONE_ARRAY + (metadata & 0x3ff) * 0xc0 == zone);
    READ(zone + 0x34, 2, size);
    READ(view + 8, 8, stats);
    REQUIRE(size && size <= sizeof(zeros));
    REQUIRE(bus->write(bus->context, element, zeros, size));

    READ(ZONE_META_TABLE, 8, meta);
    READ(K(0x79d3ab0), 8, lower);
    READ(K(0x79d3ab8), 8, upper);
    REQUIRE(lower <= element && element < upper);
    READ(meta + zone_metadata_index(element), 2, metadata);
    REQUIRE((metadata & 0xf000) != 0xe000);
    REQUIRE(ZONE_ARRAY + (metadata & 0x3ff) * 0xc0 == zone);
    READ(zone + 0x36, 2, base);
    READ(zone + 0x30, 4, divisor);
    REQUIRE((uint32_t)(divisor * ((element & 0x3fff) - base)) < divisor);

    READ(thread + T_PREEMPTION, 4, depth);
    REQUIRE(depth && depth < UINT32_MAX);
    WRITE(thread + T_PREEMPTION, 4, depth + 1);
    READ(thread + 0x1a0, 8, cpu);
    READ(cpu, 2, cpu_id);
    REQUIRE(cpu_id <= INT16_MAX);
    const uint64_t cpu_offset = cpu_id << 14;
    READ(stats + cpu_offset + 8, 8, freed);
    WRITE(stats + cpu_offset + 8, 8, freed + size);
    READ(zone + 0x40, 8, cache);
    REQUIRE(cache);
    cache += cpu_offset;
    READ(cache + 6, 2, count);
    READ(K(0x79d67b8), 2, limit);
    REQUIRE(count < limit);
    READ(cache + 0x10, 8, magazine);
    WRITE(cache + 6, 2, count + 1);
    WRITE(magazine + count * 8, 8, element);
    READ(thread + T_PREEMPTION, 4, depth);
    REQUIRE(depth > 1);
    WRITE(thread + T_PREEMPTION, 4, depth - 1);
    return 1;
}

static int vnode_open_finish(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    uint64_t resolved = 0;
    REQUIRE(in->vn_open_result >= 0);
    /* 81A96FC frees the attributes on either path. The error branch
     * skips ni_vp and writes a null output before freeing nameidata. */
    REQUIRE(free_cached_open_allocation(bus, in->thread,
        K(0x7ad97e0), in->attributes));
    if (in->vn_open_result == 0) {
        READ(in->nameidata + 0x28, 8, resolved);
        REQUIRE(resolved == in->vnode);
    }
    WRITE(in->output_slot, 8, resolved);
    return free_cached_open_allocation(bus, in->thread,
        K(0x7ad8d20), in->nameidata);
}

static int spec_open_finish(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    uint64_t spec, count;
    /* At 81E0CE8 a rejected open goes straight to the unlock arguments.
     * The caller still owns its I/O reference. No specinfo access occurs. */
    if (in->d_open_result)
        return 1;
    READ(in->vnode + V_SPECINFO, 8, spec);
    READ(spec + 0x1c, 4, count);
    REQUIRE(count < INT32_MAX);
    WRITE(spec + 0x1c, 4, count + 1);
    return 1;
}

/* kpi_vfs.c: vnode_setmountedon and vnode_clearmountedon for VBLK. */
static int vnode_update_mountedon(const struct memory_bus *bus,
    const struct vnode_open_reference *in, int mounted)
{
    uint64_t spec, flags;
    REQUIRE(vnode_lock_spin(bus, in));
    READ(in->vnode + V_SPECINFO, 8, spec);
    REQUIRE(spec);
    READ(spec + 0x10, 8, flags);
    if (mounted)
        flags |= SI_MOUNTEDON;
    else
        flags &= ~(uint64_t)SI_MOUNTEDON;
    WRITE(spec + 0x10, 8, flags);
    return vnode_unlock(bus, in);
}

int apfs_nx_vnode_open_reference(unsigned stage,
    const struct vnode_open_reference *in, read_memory read, write_memory write,
    void *context)
{
    REQUIRE(in && read && write);
    const struct memory_bus memory = {read, write, context};
    switch (stage) {
    case GET_IO_REFERENCE:
        return vnode_getwithref(&memory, in);
    case GET_OPEN_REFERENCES:
        return vnode_ref_ext(&memory, in);
    case PUBLISH_OPEN_VNODE:
        return vnode_open_finish(&memory, in);
    case PUT_IO_REFERENCE:
        return vnode_put(&memory, in);
    case COUNT_SUCCESSFUL_DEVICE_OPEN:
        return spec_open_finish(&memory, in);
    case SET_MOUNTED:
        return vnode_update_mountedon(&memory, in, 1);
    case CLEAR_MOUNTED:
        return vnode_update_mountedon(&memory, in, 0);
    }
    return 0;
}
