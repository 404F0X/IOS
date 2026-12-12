#ifndef VM_VNODE_OPS_INITIALIZE_H
#define VM_VNODE_OPS_INITIALIZE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,numops,vectors,entries,defaults;
 mapper_word pageout_ordinal,pageout_slot,pageout_implementation;
 unsigned status,returned;
} vnode_ops_initialize_result;
/*81983A8..8198414: actual inlined vfs_op_init, no arguments.
 *8198188: actual vfs_opv_init prefix to real permanent/kmem allocator.
 *81D0408..81D0504: explicit postallocator vfs_fsadd interior ABI:
 * X0 raw zero vector storage, X19 new vfstable, X21 vfs_fsentry,
 * X22 desccount, X23=AB86000, W24=desccount*numops. No allocator return
 * service is provided. All declarations/function pointers use this Bus. */
int vm_vnode_ops_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,
 vnode_ops_initialize_result*);
#endif
