#ifndef ANE_MMU_RUNTIME_ENVIRONMENT_HOOKS_H
#define ANE_MMU_RUNTIME_ENVIRONMENT_HOOKS_H
#include "mmu_runtime_service_table.h"

enum { ENVIRONMENT_HOOK_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    mapper_word current_thread,owner,recursion;
    unsigned status,returned;
} environment_hook_result;
/* Actual1E190 lock and1E1C8 unlock hook, including recursive LDADD and the
 * real9C040 command0 registry query/IRQ accounting before owner comparison.
 * The supplied Bus owns mutex, current record, registry, clock and bank.
 * Function ABI models nonstack effects/X0; its private query output is a C
 * local. No current/query pointer, return or mutex state is provided by C.
 * profile1 explicitly serializes CAS/LDADD on this single-PE component.
 * status1/2/3=missing read/write/architecture;4=unresolved original boundary.
 * Link this.c alone: timer/accounting algorithms use private export names.
 */
int runtime_environment_hook_reference(const mapper_bus *,mapper_word entry,
    mapper_word lock,mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,service_table_invoke_fn,void *,environment_hook_result *);
#endif
