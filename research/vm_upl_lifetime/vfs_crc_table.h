#ifndef VFS_CRC_TABLE_H
#define VFS_CRC_TABLE_H
#include "../ane_ap_notify/mmu_runtime_device_mapper.h"
typedef struct { mapper_word x[31],sp,pc,nzcv,q[64]; } vfs_crc_table_state;
typedef struct {
 mapper_word stop,missing,width,reads,writes,iterations,items;
 unsigned status,reached_boundary;
} vfs_crc_table_result;
/* Actual nchinit interior818D464..818D53C: MOV X8,0, queue heads, then
 * SIMD CRC table production. Stops before hash sizing at818D53C. All source
 * constants and destination bytes belong to this Bus; NZCV is four bits. */
int vfs_crc_table_reference(const mapper_bus*,const vfs_crc_table_state*,
 vfs_crc_table_result*,vfs_crc_table_state*);
#endif
