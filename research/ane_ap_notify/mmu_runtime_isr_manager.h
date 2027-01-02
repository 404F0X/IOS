#ifndef ANE_MMU_RUNTIME_ISR_MANAGER_H
#define ANE_MMU_RUNTIME_ISR_MANAGER_H
#include "mmu_runtime_object_registry.h"

enum { ISR_MANAGER_SERIALIZED_SINGLE_PE=1, ISR_MANAGER_DC_ZVA=10 };
typedef struct {
    service_table_call pending;
    heap_result heap;
    mapper_word value,object,config,storage,units,classes,nodes;
    mapper_word stop,missing,width,daif,reads,writes,actions,allocations;
    unsigned status,returned;
} isr_manager_result;
/* Actual caller7CAC..7CC8 (args[0]=configuration), wrapper8ACC, or
 * constructor276E0 (args=X0..X3: object,name,parent,unit_count).
 * A function ABI for nonstack effects/X0, not a saved native CPU context.
 * Includes real940B4/base/registry,93BEC method calloc and linked IRQ records.
 * Reads/writes/actions use this Bus; no backing, heap result or object is
 * imported. DC ZVA uses action10 at its actual93588 instruction.
 * Known1E190/1E1C8 registry hooks execute their real C implementation.
 * Other callees (including calloc runtime fallback9F688) require invoke;
 * missing read/write/action/unsupported remains status1/2/3/4 respectively.
 * Link with object_registry.c and environment_hooks.c; heap core is private.
 */
int runtime_isr_manager_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,service_table_invoke_fn,void *,isr_manager_result *);
#endif
