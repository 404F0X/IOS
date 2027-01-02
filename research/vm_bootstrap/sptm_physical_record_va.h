#ifndef VM_SPTM_PHYSICAL_RECORD_VA_H
#define VM_SPTM_PHYSICAL_RECORD_VA_H
#include "sptm_io_ranges.h"

/* Actual8D558 with X0=PA and the real caller LR. Reads the actor's own
 * record inventory, phase and VA base. Returns through its own signed
 * stack. Unknown data or pending diagnostics retain the deepest state.
 * Actions17/18 are PACIBSP/RETAB and action21 is PACIA (8D5BC signs the
 * actual8D520 comparator with E4FE). The phase bit11 branch prepares its
 * real16-byte key. The default API retains pending6CF54 without a shared
 * search dependency. The additive with_bsearch API executes that existing
 * search with an explicit authenticated8D520 leaf; no search is duplicated.
 * The bit11-clear path uses the real A7E38 scan bound and16-byte records,
 * preserves the physical subpage offset, and rejects SKIO with its actual
 * diagnostic. Saved X19/X20/FP/LR known bits survive the real stack loads.
 */
int vm_sptm_physical_record_va_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
/* Actual8D520 plain-RET leaf for the shared search callback. The search
 * performs the real BLRAA before dispatching this typed state API. */
int vm_sptm_physical_record_comparator_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
typedef int (*sptm_physical_record_comparator_fn)(const mapper_bus *, mapper_word,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *, sptm_boot_allocate_state *);
typedef int (*sptm_physical_record_bsearch_fn)(const mapper_bus *, mapper_word,
    const sptm_boot_allocate_state *, mapper_word comparator_entry,
    sptm_physical_record_comparator_fn, sptm_io_ranges_result *, sptm_boot_allocate_state *);
int vm_sptm_physical_record_va_with_bsearch_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_physical_record_bsearch_fn,
    sptm_io_ranges_result *, sptm_boot_allocate_state *out);
#endif
