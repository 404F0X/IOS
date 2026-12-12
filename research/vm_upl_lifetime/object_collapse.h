#ifndef VM_UPL_OBJECT_COLLAPSE_H
#define VM_UPL_OBJECT_COLLAPSE_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes;
 mapper_word original,object,backing,hint;
 unsigned status,returned,reached_boundary;
} upl_object_collapse_result;
/* 21G93 full entry80E8418, or explicit lock-held eligibility80E85C4 /
 * exclusive collapse-body80E86B4 ABIs. No lock/thread/zone success service.
 * Full entry consumes X0=object,X1=hint,X2=can_bypass,X30=caller_return.
 * Interior consumes actual saved-register assignments and private locals:
 * X23=current,X24=backing,X28=&current->shadow,X19=&current->shadow_offset,
 * X21=backing,X22=packed-page-base globals (normally B+79D6000),
 * X29=SP+C0; SP+40 hint,+4C can_bypass,+50 original,
 * +5C exclusive-pass,+60 &current->shadow_offset. Caller declares locking.
 * Explicit reached_boundary stops before tail unlock / resident-list walk;
 * it is distinct from returned. All counters/tunables use this Bus.
 */
int upl_object_collapse_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,void*,
 upl_object_collapse_result*);
#endif
