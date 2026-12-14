#ifndef VM_SPTM_UAT_INITIALIZE_H
#define VM_SPTM_UAT_INITIALIZE_H
#include "sptm_io_ranges.h"

/* Actual owner3 BL frame at8E4C0 (descriptor5B6F0,LR8A488), through
 * existing owner setup, its real single-page87334 allocation, owner-byte
 * publication and RETAB8D770, to BEFORE callback BLRAA8E56C. The8D674
 * spill tags are captured from this invocation's own live entry. No
 * historical SART/NVMe register values or tags enter this component. */
int vm_sptm_uat_owner_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);

/* Actual BLRAA8E56C must authenticate to7139C. Executes the UAT Global
 * register/get,593D8 publication and real /arm-io/sgx property lookups.
 * Missing/wrong-sized properties run their actual diagnostic setup to its
 * real pending call94A44/94A84; ordinary base/size reaches pending8D8F8.
 * Status4/pending is the unexecuted real callee, not successful UAT init.
 * Actions12 MRS and17/18 PAuth use the existing shared APIs. Action23
 * authenticates X8 with X17 and writes actual LR8E570 after acceptance.
 * All other branches preserve their first uncovered instruction. Link
 * io_owner,io_owner_publish,io_owner_first,io_ranges,debug_header plus
 * the existing single-page allocator and its dependencies. */
int vm_sptm_uat_initialize_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *out);
#endif
