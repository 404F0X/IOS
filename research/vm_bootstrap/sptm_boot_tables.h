#ifndef VM_SPTM_BOOT_TABLES_H
#define VM_SPTM_BOOT_TABLES_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word root,leaf_slot,pte;
 unsigned status,returned;
} sptm_boot_tables_result;
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_tables_state;
/* Actual87DE4 reserve and8810C commit. Hardware barriers use action11. */
int vm_sptm_boot_tables_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_boot_tables_result*);
int vm_sptm_boot_tables_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_tables_result*);
int vm_sptm_boot_tables_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_tables_result*,sptm_boot_tables_state*);
#endif
