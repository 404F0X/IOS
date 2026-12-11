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
 * Known private MRS getters stop with status3 and their raw opcode in missing;
 * no register value/default is selected (96EC4,D53FF4C0;970B0,D53DF700).
 * mapper.c and callbacks.c are linked once alongside this translation unit.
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
