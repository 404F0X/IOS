#ifndef VFS_STRING_CACHE_H
#define VFS_STRING_CACHE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

/* Saved VFS state carried separately by each allocation-after-call ABI. */
typedef struct {
    mapper_word name, length, hash, extra, bucket, mutex, thread, entry, return_pc;
} vfs_string_state;

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} vfs_string_result;

/* 87303B4 initializes the table lock from the startup descriptor.
 * 818D57C requests the hash table, 818D598 takes its raw zeroed storage.
 * 8189944 starts a lookup and consumes the entry and byte-buffer magazines
 * on a miss when stocked. 8189CC8 and 8189CFC resume with X0 holding
 * caller-supplied raw entry and name storage respectively. 81A4730
 * consumes the returned string in the VREG caller. 819FD4C takes the
 * VNOP_RECLAIM result in W0 and vnode in X20, and purges its identity
 * through vfs_removename to 819FD6C. Software profile 7. */
int vfs_string_cache_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], mapper_word sp, unsigned profile,
    vfs_string_state *, vfs_string_result *);
#endif
