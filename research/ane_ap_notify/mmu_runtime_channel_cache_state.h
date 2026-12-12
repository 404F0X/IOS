#ifndef ANE_RUNTIME_CHANNEL_CACHE_STATE_H
#define ANE_RUNTIME_CHANNEL_CACHE_STATE_H
#include "mmu_runtime_device_mapper.h"

/* New, explicit architectural interfaces. PC identifies the exact target DC
 * instruction; operand is its actual register operand, never a RAM write.
 * An absent callback/operation is a strict architectural boundary. */
enum { CHANNEL_CACHE_DC=11, CHANNEL_CACHE_DMB=12 };
typedef struct {
    mapper_word value,stop,missing,width,reads,writes,actions;
    mapper_word guard,threshold,line,selected,cache_requests;
    unsigned status,returned;
} channel_cache_state_result;

/* 94AC0..94C24 live geometry producer, 95974 dispatcher, 959AC line loop,
 * A53B8/93060 whole-cache clean/set-way algorithm. args are original X0..4.
 * The producer's natural boundary is94C24, not a function return. No CPU
 * register input, cache completion, or initial DATA byte is supplied here. */
int runtime_channel_cache_state_reference(const mapper_bus *,mapper_word entry,
    const mapper_word args[5],mapper_word return_pc,channel_cache_state_result *);
/* Two explicit software ABI stages on one Bus: run the real producer to
 *94C24, then call95974(buffer,length). The caller must arrange this ancestor
 * before any alignment getter or pool/channel consumer that uses its table. */
int runtime_channel_cache_prepared_reference(const mapper_bus *,mapper_word buffer,
    mapper_word length,mapper_word return_pc,channel_cache_state_result *);
#endif
