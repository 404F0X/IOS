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

/* Continue the actual vnode_initialize (A742C64) or vnode_create_ext
 * (A742D04) return. W0 is the returned errno, X29 the caller frame,
 * X19 the vnode parameters, X24 the vnode output slot. A742C64 copies
 * X29+10 to that slot. Nonzero X27 restores name/length/hash using
 * X27/W23/W28. Errors stop at A742C80 with all preceding writes retained.
 * The successful path then runs the ordinary inode backlink above. */
int apfs_source_finish_reference(const mapper_bus *,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,unsigned profile,
 apfs_vnode_prepare_result *);
#endif
