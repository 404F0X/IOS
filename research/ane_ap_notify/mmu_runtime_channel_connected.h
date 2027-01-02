#ifndef ANE_MMU_RUNTIME_CHANNEL_CONNECTED_H
#define ANE_MMU_RUNTIME_CHANNEL_CONNECTED_H
#include "mmu_runtime_channel_handshake.h"
#include "mmu_runtime_channel_ipc.h"
#include "mmu_runtime_environment_hooks.h"

typedef struct {
    channel_host_result host;
    channel_ipc_result mapping,caller;
    mapper_word reads,writes,actions;
    unsigned mapping_entered,caller_entered;
    channel_ipc_result formatter,object;
    mapper_word object_calls;
    channel_ipc_result released;
    mapper_word release_calls;
    environment_hook_result registry_hook;
    mapper_word registry_hook_calls;
} channel_connected_result;
/*7478/7508 host fields/copy/map → actual2C920 → actual7984 caller on one Bus.
 * Function/interior ABI: every incoming private stack argument must already be
 * present. Caller-return is explicit, with no claim to reconstruct native PAC,
 * saved GPR/SIMD or a native AP response. No allocation/mapping return is supplied.
 * host.base exposes the final status and accumulated effects; nested results
 * retain the actual inner pending call. The original APIs/layouts are unchanged. */
int runtime_channel_connected_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word caller_return,
    mapper_word daif,unsigned execution_profile,service_table_invoke_fn,
    void *,channel_connected_result *);
#endif
