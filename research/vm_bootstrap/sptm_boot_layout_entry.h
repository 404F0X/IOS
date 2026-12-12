#ifndef VM_SPTM_BOOT_LAYOUT_ENTRY_H
#define VM_SPTM_BOOT_LAYOUT_ENTRY_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word parameters[4],descriptor_count,processed,assigned,group_updates,shifted;
 mapper_word cursor,isolated,phase_before,phase_after;
 unsigned status,returned;
} sptm_boot_layout_entry_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_layout_entry_state;
/* Ordinary88770 prologue and real layout prefix, internal boundary88A78.
 * x0..3=virt,phys,firstAvailable,size; all input x/SP are raw function ABI.
 * Profile8 uses real PACIBSP/RETAB actions17/18, including87A74 VA->PA.
 * The enclosing function has not returned at this prefix boundary. */
int vm_sptm_boot_layout_entry_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word x[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_layout_entry_result*);
int vm_sptm_boot_layout_entry_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word x[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_layout_entry_result*,
 sptm_boot_layout_entry_state*);
#endif
