#ifndef ANE_MMU_RUNTIME_CACHE_CONTROLLER_H
#define ANE_MMU_RUNTIME_CACHE_CONTROLLER_H
#include "mmu_runtime_device_mapper.h"
#include "mmu_runtime_callbacks.h"
#include "mmu_runtime_heap.h"

typedef struct {
    mapper_word pc,target,arguments[4],defined_argument_mask,return_pc;
} cache_control_call;
typedef struct {
    mapper_word value,stop,missing,width;
    unsigned status,returned;
} cache_control_callee;
typedef int (*cache_control_invoke)(void *,const cache_control_call *,cache_control_callee *);
typedef struct {
    mapper_result mapper;
    heap_result heap;
    ane_callback_result callback;
    cache_control_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions,allocations,calls;
    unsigned status,returned;
} cache_control_result;

/* Native96C14 command1. Same Bus RAM/TTBR/DAIF; serialized heap/callback
 * mutation, no foreign snapshots. The actual6MiB mapper,97218 tuning-table
 * algorithm and955BC/A0224 callback writers execute directly. The optional
 * invoke must execute an unresolved virtual callee, never replay its result.
 * Missing memory/action/callee reports status1/2/3/4 at its real instruction.
 * Known getters/setters execute directly using MAPPER_MRS/MAPPER_MSR. MRS
 * reads require independent architectural observations; missing actions stop
 * status3/raw opcode/width8 (96EC4,D53FF4C0;970B0,D53DF700).
 * Variant detection executes the actual95344 MIDR/MPIDR classification;
 * Device64 reads and writes use the current Bus and retain strict failures.
 * Command1 executes actual object spinlock/IRQ/MSR publication before return.
 * Commands4/5 execute the actual policy/conditional invalidation/restore,
 * CPU policy and Device RMW methods; command8 performs the actual indexed
 * vtable query into X3. Commands2/3 and6/7 use their real return branches.
 * CPU/private register actions and Device observations remain caller inputs.
 * Active IRQ accounting reuses timer_accounting_start/end/phase and the
 * actual94644 timer method; counter and trace transport remain strict inputs.
 * Other unresolved callback callees remain strict.
 * mapper.c, callbacks.c and timer.c are linked once alongside this unit.
 * No hardware register values or initial RAM are selected by this API. */
int runtime_cache_controller(const mapper_bus *,const mapper_word registers[31],
    mapper_word ttbr0,mapper_word daif,cache_control_invoke,void *,cache_control_result *);
/* Continue actual96C64 without replaying mapping. receiver is retained X19;
 * return_pc is original outer LR saved at SP+18, not mapping-call X30. */
int runtime_cache_controller_resume96c64(const mapper_bus *,mapper_word receiver,
    mapper_word return_pc,mapper_word ttbr0,mapper_word daif,
    cache_control_invoke,void *,cache_control_result *);
/* Independently callable native97218 tuning method: X0=receiver, X1=table.
 * This API consumes the current same-image default selector bytes and real
 * table entries, performs their32/64-bit RMWs and actual barrier/DAIF actions. */
int runtime_cache_controller_tuning(const mapper_bus *,mapper_word receiver,
    mapper_word table,mapper_word daif,cache_control_invoke,void *,cache_control_result *);
#endif
