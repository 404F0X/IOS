#ifndef VFS_NAME_COPY_H
#define VFS_NAME_COPY_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    mapper_word value, stop, missing, width, reads, writes;
    unsigned status, returned;
} vfs_name_copy_result;

/* 21G93 strncpy at 8126370, called by vfs_addname at 8189D0C.
 * The caller owns source, destination and the exact strnlen tables at
 * 7FC6800/7FC6810. Vector reads use two ordered eight-byte Bus beats.
 * Short forward memcpy and short zero padding retain their original PCs.
 * Private helper register-save stacks and inactive-PAuth returns are the
 * software function ABI. Other copy paths retain an instruction boundary.
 */
int vfs_name_copy_reference(const mapper_bus *, mapper_word dst,
    mapper_word src, mapper_word len, mapper_word capacity,
    vfs_name_copy_result *);
#endif
