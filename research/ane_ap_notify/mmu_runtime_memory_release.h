#ifndef ANE_MMU_RUNTIME_MEMORY_RELEASE_H
#define ANE_MMU_RUNTIME_MEMORY_RELEASE_H
#include "mmu_runtime_channel_ipc.h"
/* Actual93B4C method-heap release, including both93974 range checks and
 * boundary-tag coalescing. Runtime-heap fallback remains its real9F7AC call.
 * The Bus owns heap inventory/locks/chunk headers; no ownership is assumed.
 * Function ABI93B4C(pointer), caller LR and current DAIF are explicit. profile1
 * is serialized single-PE software execution, not native device provenance.
 * Result keeps exact stop/missing/width, ordered Bus effects and incidental X0
 * on return (normal unlock returns0 through A51D0); this is a void release API.
 * No private stack Frame is synthesized; raw targets retain their full Frames.
 * An unprovided runtime-free invoke stays strict9F7AC, never successful. */
int runtime_memory_release_reference(const mapper_bus*,mapper_word pointer,
    mapper_word return_pc,mapper_word daif,unsigned profile,
    service_table_invoke_fn,void*,channel_ipc_result*);
#endif
