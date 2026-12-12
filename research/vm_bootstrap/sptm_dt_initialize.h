#ifndef VM_SPTM_DT_INITIALIZE_H
#define VM_SPTM_DT_INITIALIZE_H
#include "macho_query.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word root,length,wrapper,node,old_phase,phase_operand,phase;
 unsigned status,returned;
} sptm_dt_initialize_result;
/* base=entry-0x72924. Profile7 is inactive PAuth. Profile8 requests action17
 * PACIBSP(raw LR, *out initially caller SP) and action18 RETAB(restored
 * signed LR, *out initially caller SP). Missing actions stop at the word. */
int vm_sptm_dt_initialize_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_dt_initialize_result*);
#endif
