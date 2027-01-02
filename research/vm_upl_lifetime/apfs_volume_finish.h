#ifndef APFS_VOLUME_FINISH_H
#define APFS_VOLUME_FINISH_H
#include "apfs_volume.h"

/* Explicit service results for the ordinary 21G93 constructor tail.
 * clock_seconds is the signed seconds returned by 848E0D4, before hourly
 * truncation. allocation_return is the actual nonnull 192-byte allocation
 * returned by 85ED4C4. Its caller-visible accounting is performed here;
 * heap/magazine metadata and allocation zeroing remain the service boundary.
 * Lock groups, attributes, device name and live saved frame come from bus RAM.
 * The bus is serialized; atomic counters have their single-thread semantics.
 * PAC is opaque, as in the predecessor's saved-frame contract.
 */
typedef struct {
    int64_t clock_seconds;
    mapper_word allocation_return;
} apfs_volume_finish_inputs;

/* Continue apfs_volume_start_reference at A7CBD9C and restore its caller.
 * Only X0, X19..X30 and SP are function outputs; volatile scratch is abstract.
 * Snapshot/suffixed names and failed allocation stop at explicit boundaries.
 */
int apfs_volume_finish_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,const apfs_volume_finish_inputs *,apfs_query_result *);
/* Compose the original hand-written constructor with this tail on one bus. */
int apfs_volume_complete_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,const apfs_volume_finish_inputs *,apfs_query_result *);
#endif
