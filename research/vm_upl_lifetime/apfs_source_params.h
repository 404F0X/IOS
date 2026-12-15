#ifndef RECOVERED_APFS_SOURCE_PARAMS_H
#define RECOVERED_APFS_SOURCE_PARAMS_H
#include "apfs_vnode_prepare.h"

/* Ordinary-file A7429BC continuation. X26=FP-E0, X20=volume,
 * X21=unlocked inode, X19=componentname, X24=output slot, X22!=0,
 * X27=0, FP+10 contains an allocated empty vnode. The inode has no xfields.
 * Profile 7 is the serialized inactive-PAuth analysis ABI. On the supported
 * path stop=81A9158 and pending carries the actual initialization arguments.
 */
int apfs_source_params_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_vnode_prepare_result *);
#endif
