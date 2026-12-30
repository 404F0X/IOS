#ifndef APFS_NX_FIRST_H
#define APFS_NX_FIRST_H

#include "apfs_nx_cache_state.h"

#ifdef __cplusplus
extern "C" {
#endif

#define APFS_NX_FIRST_BLOCK_SIZE 4096u
#define APFS_NX_FIRST_GC_SLOTS 16u

typedef enum {
    APFS_NX_FIRST_OK = 0,
    APFS_NX_FIRST_INVALID = 1,
    APFS_NX_FIRST_STATE = 2,
    APFS_NX_FIRST_CAPACITY = 3,
    APFS_NX_FIRST_GC_FULL = 12
} apfs_nx_first_status;

/* Allocated, retained type-1 nx_t. The allocator/refcount/lock fields are
 * supplied by the caller. Addresses in these images are guest addresses;
 * the implementation never dereferences them as host pointers. */
typedef struct {
    uint64_t cache_address;                 /* 000 */
    uint64_t reserved_008;
    uint64_t flags;                         /* 010 */
    uint64_t reference_address;
    uint32_t reserved_020;
    uint32_t type;                          /* 024 */
    uint32_t reserved_028;
    uint32_t object_bytes;
    uint32_t data_bytes;                    /* 030 */
    uint32_t reserved_034;
    uint64_t data_address;                  /* 038 */
    uint64_t reserved_040;
    uint64_t hash_next;
    uint64_t hash_previous_slot;            /* 050 */
    uint64_t queue_next;
    uint64_t queue_previous_slot;           /* 060 */
    uint64_t reserved_068;
    uint64_t oid;
    uint64_t xid;
    uint8_t reserved_080[0x40];
    uint64_t nxsb_address;                  /* 0c0 */
    uint64_t device_address;
    uint64_t nx_cache_address;
    uint8_t reserved_0d8[0x5a];
    uint8_t initialized;                    /* 132 */
    uint8_t reserved_133[13];
    uint32_t sector_size;                   /* 140 */
    uint32_t sectors_per_block;
    uint32_t field_148;
    uint8_t field_14c;
    uint8_t opaque_14d[0x73];
    uint64_t keybag_address;                /* 1c0 */
    uint8_t opaque_1c8[16];
    apfs_nx_cache_queue queue_1d8;
    uint8_t opaque_1e8[32];
    apfs_nx_cache_queue queue_208;
    uint8_t opaque_218[0x1f0];
    uint64_t field_408;
    uint8_t opaque_410[0x98];
} apfs_nx_first_object;

typedef struct {
    uint8_t opaque_lock[16];
    uint64_t reserved_10;
    uint64_t reserved_18;
    uint64_t callback_address;
    uint64_t object_address;
    uint64_t reserved_30[3];
} apfs_nx_first_keybag;

typedef struct {
    uint64_t cache_address;
    uint64_t object_address;
    uint64_t data_address;
    uint64_t device_address;
    uint64_t keybag_address;
    uint64_t keybag_callback_address;
    uint64_t block_count;
    uint32_t sector_size;
} apfs_nx_first_config;

typedef struct {
    uint64_t callback_address;
    uint64_t object_address;
} apfs_nx_first_gc_entry;

/* Normal fresh-container descriptor initialization, with a zero payload
 * after the pre-existing 32-byte object header. Initial next_oid=1024 and
 * next_xid=1 are the observed initializer policy. Kernel lock initialization,
 * allocation, global byte accounting and callback execution are excluded.
 * Opaque object lock storage is preserved; the keybag lock is a zero
 * placeholder. Host arguments must be disjoint writable objects. */
apfs_nx_first_status apfs_nx_first_initialize(const apfs_nx_first_config *config,
    apfs_nx_first_object *object, uint8_t block[APFS_NX_FIRST_BLOCK_SIZE],
    apfs_nx_first_keybag *keybag);

/* Publish OID 1 to its empty bucket and the empty first cache queue.
 * Nonempty/repeated publication is outside this first-object operation.
 * All addresses come from config/cache; bucket_capacity counts entries.
 * The output pointer slot must initially be zero. Errors preserve outputs. */
apfs_nx_first_status apfs_nx_first_publish(const apfs_nx_first_config *config,
    apfs_nx_first_object *object, apfs_nx_cache_state *cache,
    uint64_t *buckets, size_t bucket_capacity, uint64_t *published_address);

/* XNU registration table: callback==0 marks a free entry, irrespective of
 * its old context. A full table returns ENOMEM (12), without modification.
 * Serialization/owner locking is the caller's responsibility. */
apfs_nx_first_status apfs_nx_first_gc_register(
    apfs_nx_first_gc_entry table[APFS_NX_FIRST_GC_SLOTS],
    uint64_t callback_address, uint64_t object_address);

/* Replace the temporary NXSB with an already validated caller-owned media
 * block. This is the post-policy, nonvirtual, flags=0 path. Copies all 4096
 * bytes, then updates cache+0x180 (nx) and +0x188 (next_oid). No validation,
 * checksumming, media selection, ioctl dispatch, or name copy is performed.
 * The source may overlap the destination. Errors preserve all outputs. */
apfs_nx_first_status apfs_nx_first_select_media(
    const apfs_nx_first_config *config, const apfs_nx_first_object *object,
    apfs_nx_cache_state *cache, uint8_t block[APFS_NX_FIRST_BLOCK_SIZE],
    const uint8_t *validated_media, size_t media_bytes);

#ifdef __cplusplus
}
#endif
#endif
