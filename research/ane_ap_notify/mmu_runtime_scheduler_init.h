#ifndef ANE_MMU_RUNTIME_SCHEDULER_INIT_H
#define ANE_MMU_RUNTIME_SCHEDULER_INIT_H
#include "mmu_runtime_cache_controller.h"

typedef struct {
    mapper_word value,stop,missing,width,reads,writes,actions,calls;
    unsigned status,returned;
} scheduler_init_result;

/* Actual9C3FC..9C49C for the pinned T8132 ANE image, UUID
 * ccdf9835-1b7b-3e14-b2f9-a57ed24f0167. X0 flags, W1 interval, X30 return.
 * _rtk_threads is the actual empty [4B8000,4B8000) section: the descriptor
 * loop has zero iterations, so no9B200 call or descriptor read is invented.
 * mapper_bus and the established callee ABI are shared with the controller.
 * No architecture, Device or callee operation occurs on this target path.
 * A missing write stops status2 at its original PC/address/width, retaining
 * earlier writes. Returned callback addresses are produced by actual ADRs.
 */
int runtime_scheduler_init(const mapper_bus *,mapper_word flags,
    mapper_word interval,mapper_word return_pc,cache_control_invoke,void *,
    scheduler_init_result *);

typedef struct {
    scheduler_init_result core;
    mapper_word thread,old_priority,new_priority,effective_priority,daif;
} scheduler_priority_result;
/* Actual9C150 wrapper and9BF84 priority change. This uses only current Bus
 * ready links, inheritance list, lock and architectural bank. daif is the
 * caller's bank; every actual MRS is also issued through MAPPER_MRS/raw word.
 * The9B6C0 current-thread sentinel4 branch executes directly. Its other
 * branch stops at9B6FC/94754, retaining earlier mutations. The optional
 * state3 callee9B030 uses the existing strict invoke ABI. */
int runtime_scheduler_priority(const mapper_bus *,mapper_word thread,
    mapper_word new_priority,mapper_word return_pc,mapper_word daif,
    cache_control_invoke,void *,scheduler_priority_result *);

typedef struct {
    scheduler_priority_result scheduler;
    heap_result heap;
    mapper_word requested,allocations,initial_available,final_available;
} scheduler_pool_result;
/* Actual9B0E8/9A890. The requested available-record count is the wrapped
 * uint32 product of the first two arguments. Each needed malloc256 builds
 * eight32-byte records using the current runtime heap, not return services.
 * Same serialized scheduler lock/IRQ algorithms; missing heap initialization
 * or contended mutex remains a strict original-PC boundary. */
int runtime_scheduler_pool_reserve(const mapper_bus *,mapper_word units,
    mapper_word multiplier,mapper_word return_pc,mapper_word daif,
    cache_control_invoke,void *,scheduler_pool_result *);
#endif
