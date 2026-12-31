#ifndef APFS_NX_VNODE_OPEN_INTERNAL_H
#define APFS_NX_VNODE_OPEN_INTERNAL_H

/* Bus, object offsets and lock/context operations shared by the two
 * vnode_put paths. Each translation unit exports only its own model. */
#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include "apfs_nx_vnode_open_reference.h"

struct memory_bus {
    read_memory read;
    write_memory write;
    void *context;
};

#define K(offset) (UINT64_C(0xfffffe0000000000) + (offset))
#define ZONE_ARRAY K(0xab60f40)
#define ZONE_META_TABLE K(0x79d3b18)

enum {
    V_LOCK = 0x08,
    V_FLAG = 0x54,
    V_LFLAG = 0x58,
    V_REFERENCES = 0x5b,
    V_USECOUNT = 0x60,
    V_IOCOUNT = 0x64,
    V_TYPE = 0x70,
    V_SPECINFO = 0x78,
    V_WRITECOUNT = 0xb0,
    V_HOLDCOUNT = 0xb4,
    T_PREEMPTION = 0x1a8,
    T_MUTEX_TOKEN = 0x4a0,
    VL_SUSPENDED = 0x01,
    VL_DRAIN = 0x02,
    VL_TERMINATE = 0x04,
    VL_DEAD = 0x10,
    VRAGE = 0x10,
    VREG = 1,
    FWRITE = 0x02,
    O_EVTONLY = 0x8000,
    SPIN_OWNER_BITS = 0x30000000,
    SI_MOUNTEDON = 0x01,
};

static inline int read_word(const struct memory_bus *bus, uint64_t address,
    size_t size, uint64_t *value)
{
    unsigned char bytes[8];
    if (!bus->read(bus->context, address, bytes, size))
        return 0;
    *value = 0;
    for (size_t i = 0; i < size; ++i)
        *value |= (uint64_t)bytes[i] << (i * 8);
    return 1;
}

static inline int write_word(const struct memory_bus *bus, uint64_t address,
    size_t size, uint64_t value)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < size; ++i)
        bytes[i] = (unsigned char)(value >> (i * 8));
    return bus->write(bus->context, address, bytes, size);
}

#define REQUIRE(condition) do { if (!(condition)) return 0; } while (0)
#define READ(address, size, value) REQUIRE(read_word(bus, (address), (size), &(value)))
#define WRITE(address, size, value) REQUIRE(write_word(bus, (address), (size), (value)))

static inline int vnode_lock_spin(const struct memory_bus *bus,
    const struct vnode_open_reference *in)
{
    uint64_t token, depth, owner;
    READ(in->thread + T_MUTEX_TOKEN, 4, token);
    READ(in->thread + T_PREEMPTION, 4, depth);
    REQUIRE(token && token <= 0x0fffffff && depth && depth < UINT32_MAX);
    WRITE(in->thread + T_PREEMPTION, 4, depth + 1);
    READ(in->vnode + V_LOCK, 8, owner);
    REQUIRE(!owner);
    WRITE(in->vnode + V_LOCK, 8, token | SPIN_OWNER_BITS);
    return 1;
}

static inline uint64_t zone_metadata_index(uint64_t address)
{
    return (uint32_t)(address >> 14) * UINT64_C(16);
}

static inline int vfs_context_current(const struct memory_bus *bus, uint64_t thread)
{
    uint64_t context, lower, upper, reciprocal, meta, zone, owner;
    READ(thread + 0x3e0, 8, context);
    READ(K(0x79d3ac0), 8, lower);
    READ(K(0x79d3ac8), 8, upper);
    REQUIRE(lower <= context && context < upper);
    READ(K(0x79d8850), 4, reciprocal);
    uint32_t to_page_end = 0x4000 - (context & 0x3fff);
    REQUIRE((uint32_t)(to_page_end * reciprocal) < reciprocal);
    READ(ZONE_META_TABLE, 8, meta);
    READ(meta + zone_metadata_index(context), 2, zone);
    REQUIRE((zone & 0x3ff) == 3);
    READ(context, 8, owner);
    return owner == thread;
}

#endif
