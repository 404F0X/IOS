#ifndef APFS_NX_CACHE_STATE_H
#define APFS_NX_CACHE_STATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fresh, ordinary single-device cache, 4096-byte blocks, empty boot command
 * line, mount_flags bit 0 clear, before the first NX object request.
 * The 1 TiB ceiling is a model input bound, not an observed APFS limit. */
#define APFS_NX_CACHE_STATE_MAX_MEMORY (UINT64_C(1) << 40)
#define APFS_NX_CACHE_STATE_MAX_BUCKETS 4096u
#define APFS_NX_CACHE_STATE_AUX_ENTRIES 256u

typedef enum {
    APFS_NX_CACHE_STATE_OK = 0,
    APFS_NX_CACHE_STATE_INVALID = 1,
    APFS_NX_CACHE_STATE_RANGE = 2,
    APFS_NX_CACHE_STATE_CAPACITY = 3
} apfs_nx_cache_state_status;

typedef struct {
    uint64_t max_mem;
    uint64_t cache_address;
    uint64_t buckets_address;
    uint64_t auxiliary_address;
    /* External clock readings, in whole seconds, at the two init calls. */
    uint64_t manager_time_seconds;
    uint64_t cache_time_seconds;
    uint32_t block_size;
} apfs_nx_cache_state_config;

typedef struct {
    uint32_t initial_objects;
    uint32_t objects;
    uint32_t buckets;
    uint32_t auxiliary_entries;
    uint64_t byte_capacity;
    uint64_t manager_budget;
} apfs_nx_cache_state_requirements;

typedef struct {
    uint64_t first;
    uint64_t last_slot_address;
} apfs_nx_cache_queue;

/* Offset-compatible little-endian images. Opaque lock spans are zero
 * placeholders, NOT initialized kernel locks. Reserved spans are zero in
 * fresh storage. Queue last-slot addresses refer to the caller's virtual
 * cache_address, never to this struct's host address. */
typedef struct {
    uint8_t opaque_locks[0x188];
    uint64_t field_188;
    uint64_t field_190;
    uint8_t reserved_198[0x100];
    uint32_t block_size;                 /* +0x298 */
    uint32_t batch_objects;
    uint32_t object_capacity;
    uint8_t reserved_2a4[12];
    uint32_t bucket_count;
    uint32_t bucket_mask;
    uint64_t buckets_address;
    uint8_t reserved_2c0[24];
    apfs_nx_cache_queue queues[8];        /* +0x2d8 */
    uint8_t reserved_358[8];
    uint64_t auxiliary_address;
    uint8_t reserved_368[64];
    uint64_t byte_capacity;              /* +0x3a8 */
    uint64_t batch_bytes;
    uint64_t byte_target;
    uint8_t reserved_3c0[0x130];
    uint64_t time_seconds;               /* +0x4f0 */
    uint8_t reserved_4f8[24];
} apfs_nx_cache_state;

typedef struct {
    uint8_t opaque_lock[0x28];
    uint64_t max_mem;
    uint64_t budget;
    uint8_t reserved_38[0x168];
    uint64_t time_seconds;               /* +0x1a0 */
    uint8_t reserved_1a8[8];
} apfs_nx_cache_manager_state;

/* Query the exact required uint64_t array lengths without allocating.
 * Outputs are unchanged on error. Zero memory and non-4096 blocks are
 * invalid; memory above MAX_MEMORY is outside this model. */
apfs_nx_cache_state_status apfs_nx_cache_state_measure(uint64_t max_mem,
    uint32_t block_size, apfs_nx_cache_state_requirements *requirements);

/* No allocation, callbacks, I/O, machine-code execution, or host pointer
 * dereference through virtual addresses. All host outputs and config must
 * be disjoint, suitably aligned, writable objects. Capacities count uint64_t
 * elements; extra elements are untouched. Virtual ranges must be nonzero,
 * 8-byte aligned, nonoverlapping, and must not wrap. Errors leave all outputs
 * untouched. Arrays contain actual empty bucket/auxiliary entries.
 *
 * Not modeled: lock implementation/tag/group bookkeeping, allocator and
 * global publication/accounting, sysctl/boot parsing, clock conversion,
 * error/reuse paths, subsequent object creation and I/O. The manager output
 * represents a newly initialized singleton, not a shared manager update. */
apfs_nx_cache_state_status apfs_nx_cache_state_init(
    const apfs_nx_cache_state_config *config,
    apfs_nx_cache_state *cache, apfs_nx_cache_manager_state *manager,
    uint64_t *buckets, size_t bucket_capacity,
    uint64_t *auxiliary, size_t auxiliary_capacity);

#ifdef __cplusplus
}
#endif
#endif
