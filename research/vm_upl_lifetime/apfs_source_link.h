#ifndef APFS_SOURCE_LINK_H
#define APFS_SOURCE_LINK_H
#include "apfs_vnode_prepare.h"

/* 21G93 ordinary inode/vnode success continuation A742D10..A742D58.
 * X21 = inode; X24 = address of vnode output slot; SP = original workspace.
 * The caller has successfully published vnode.v_data and holds the inode
 * lock. This continuation reads the mode/link count, sets VT_APFS (25),
 * and publishes inode+0x20. It neither allocates nor fabricates v_data.
 * The link-count >=2 helper calls keep their actual unresolved boundaries.
 * Profile 7 uses the existing inactive-PAuth software CPU ABI.
 */
int apfs_source_link_reference(const mapper_bus *,const mapper_word registers[31],
 mapper_word sp,unsigned profile,apfs_vnode_prepare_result *);
#endif
