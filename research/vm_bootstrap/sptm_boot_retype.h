#ifndef VM_SPTM_BOOT_RETYPE_H
#define VM_SPTM_BOOT_RETYPE_H
#include "macho_query.h"
typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_retype_state;
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word pages,changed,old_kind,new_kind,permission_calls;
 unsigned status,returned;
} sptm_boot_retype_result;
/* Actual87B68 startup page-kind transition. X0=physical start, W1=page
 * count, W2=expected kind, W3=new kind. The caller owns all RAM/CPU state. */
int vm_sptm_boot_retype_state_at_reference(const mapper_bus*,
 mapper_word image_base,mapper_word entry,const sptm_boot_retype_state*,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_retype_result*,sptm_boot_retype_state*);
#endif
