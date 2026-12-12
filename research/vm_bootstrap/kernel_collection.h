#ifndef VM_KERNEL_COLLECTION_H
#define VM_KERNEL_COLLECTION_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word header,slide,base,lowest,highest,lowest_ro,highest_ro,members;
 unsigned status,returned;
} kernel_collection_result;
/* Target PE_set_kc_header and kernel_collection_adjust_mh_addrs. All headers,
 * output pointers, stack arguments and mutable symbol bytes belong to the
 * caller's image-input Bus. This does not execute native chained fixups/PAC.
 */
int vm_kernel_collection_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,kernel_collection_result*);
#endif
