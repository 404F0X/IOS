#ifndef VM_BOOTSTRAP_EARLY_MAP_ALLOCATE_H
#define VM_BOOTSTRAP_EARLY_MAP_ALLOCATE_H
#include "../typed_heap/iomalloc_allocator.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word zone,stats,thread,metadata,bitmap,element,bit,free_before,free_after;
 unsigned status,returned;
} early_map_allocate_result;
/* Real map-create/uncached prefix:80D4ED8,8089564; actual cache-byte
 * continuation80895FC and explicit post-randomizer ABI8089604. The latter
 * does not supply a PRNG return: it retains native entropy failure separately.
 * 8089888 resumes actual unlock/zero-check,80D4F14 the real map caller;
 * 8138C34 exposes the earlier random_bool_init producer prefix.
 * All bitmap, round-robin, metadata and free-count results use this Bus.
 * Later-stage zero-initialized result fields are undefined before that stage. */
/* A nonzero pmap executes80D4F80 PACDA X17,X16 through action10:
 * operand=raw pmap;initial*out=((map+40)&FFFFFFFFFFFF)|(250C<<48);
 * output=signed data pointer stored at map+40. The callback must bind the
 * actual PACDA word and supply its own DA signing domain. Refusal stops
 * status3 at80D4F80 with missing=DAC10A11 before the pointer store.
 * The pmap pointee is not read by this constructor; a nonnull function ABI
 * provides no initialized pmap inventory or native startup completion. */
int vm_early_map_allocate_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,early_map_allocate_result*);
/* Full randomizer connection: invoke must execute8138D14 on this same Bus.
 * The earlier API retains its original strict cache/refill prefix. */
int vm_early_map_allocate_connected_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,early_map_allocate_result*);
#endif
