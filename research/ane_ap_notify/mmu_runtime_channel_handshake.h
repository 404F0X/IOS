#ifndef ANE_MMU_RUNTIME_CHANNEL_HANDSHAKE_H
#define ANE_MMU_RUNTIME_CHANNEL_HANDSHAKE_H
#include "mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value,config,stop,missing,width,daif,reads,writes,actions;
    mapper_word gpio_object,gpio_calls,boot_stub,boot_stub_length,handshake_flags;
    unsigned status,returned;
} channel_handshake_result;
/* Original7D5C caller and72F4 handshake prefix. Private outgoing arguments and
 * 568C scratch are C locals. Normal and Device memory share the strict Bus;
 * the caller supplies the current registers rather than a reconstructed CPU. */
int runtime_channel_handshake_reference(const mapper_bus *,const mapper_word registers[31],
    mapper_word sp,mapper_word daif,unsigned serialized_profile,
    service_table_invoke_fn,void *,channel_handshake_result *);

/* Distinct interior ABI: does not alter the retained prefix result/cache. */
typedef struct {
    channel_handshake_result base;
    mapper_word entry,header,physical_header,ipc_descriptor,map_length;
    mapper_word copy_destination,copy_count,diagnostic_string,diagnostic_line;
    mapper_word mapping_calls,unmapping_calls;
} channel_host_result;
/*7478 consumes explicit GPIO1/GPIO0 values and calls the real cached-range
 * mapper3B73C.7508 accepts the original function's already-mapped X0 as an
 * interior state. The supplied Bus includes this entry's live stack arguments;
 * other local spills remain C locals. Unknown slow map/IPC callees stay strict. */
int runtime_channel_host_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word daif,
    unsigned serialized_profile,service_table_invoke_fn,void *,channel_host_result *);
/* Optional post-host tail. All addresses and incoming private stack bytes belong
 * to this same Bus. The callback starts at the actual7978/7980 map-call ABI;
 * status/effects returned here are produced by that continuation, not a service
 * supplying a mapped address. The original host API retains its strict tail. */
typedef struct {
    mapper_word mapper,physical,length,gpio_slot,sp,daif;
} channel_host_tail_call;
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    unsigned status,returned;
} channel_host_tail_result;
typedef int (*channel_host_tail_fn)(void *,const channel_host_tail_call *,
                                    channel_host_tail_result *);
int runtime_channel_host_with_tail_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word daif,
    unsigned serialized_profile,service_table_invoke_fn,void *,
    channel_host_tail_fn,void *,channel_host_result *);
#endif
