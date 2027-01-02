#ifndef VFS_VNODE_PAGEOUT_BUS_H
#define VFS_VNODE_PAGEOUT_BUS_H
#include "vnode_reference.h"
enum {
 VFS_PAGEOUT_SERIALIZED_LSE=1,
 VFS_PAGEOUT_PAUTH_INACTIVE=2,
 VFS_PAGEOUT_OPAQUE_RETURN=4
};
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,calls;
 mapper_word sp,vnode,upl,context,thread,argument_record,error,result;
 unsigned status,returned;
} vfs_vnode_pageout_bus_result;
/* Full target84FBD4C entry; x0..6=(vp,upl,upl_offset,file_offset,size,flags,
 * errorp), sp is incoming caller SP. Private callee-save/PAC stack scaffolding
 * is excluded from this function ABI; the actual 0x100-byte frame's argument
 * records and out-parameters are written to this same Bus at their real PCs.
 * Profile bits explicitly select serialized LSE, inactive pointer auth and
 * an opaque caller-return capability. Missing bits stop at the actual op;
 * no CPU/key/reset value is inferred. Authenticated mode is currently strict.
 * Calls use service_table_call, exact defined args and real return_pc. No
 * invoke means a strict pending callee, never a filesystem/UPL success.
 * Status0=return,1=read,2=write,3=architecture/profile,4=pending callee.
 * This is an ABI/persistent-state model, not a complete Native CPU Frame.
 */
int vfs_vnode_pageout_bus_reference(const mapper_bus*,const mapper_word x[31],
 mapper_word sp,mapper_word caller_return,unsigned profile,
 service_table_invoke_fn,void*,vfs_vnode_pageout_bus_result*);
#endif
