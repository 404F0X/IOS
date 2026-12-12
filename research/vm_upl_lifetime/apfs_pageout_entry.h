#ifndef APFS_PAGEOUT_ENTRY_H
#define APFS_PAGEOUT_ENTRY_H
#include "vnode_pageout_bus.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word sp,argument_record,vnode,mount,volume,fsnode,initial_flags;
 unsigned status,returned;
} apfs_pageout_entry_result;
/* A74492C original entry: x0 points to this Bus's existing40B VNOP record.
 * sp is actual incoming SP, return_pc the caller's original LR. Profile uses
 * VFS_PAGEOUT_PAUTH_INACTIVE/OPAQUE_RETURN; native authentication is strict.
 * Implements actual vnode_mount/fsprivate/fsnode accessors and entry gates.
 * The next vnode_isrecycled/trace/diagnostic call is a strict invoke, not a
 * filesystem success. If that call truly returns, its continuation boundary
 * is retained unless implemented here. No inode or volume is constructed.
 * Function-ABI excludes only private callee-save/PAC stack scaffolding.
 */
int apfs_pageout_entry_reference(const mapper_bus*,const mapper_word x[31],
 mapper_word sp,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,apfs_pageout_entry_result*);
#endif
