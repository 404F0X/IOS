#ifndef VM_SPTM_BOOT_RUNTIME_BLOBS_H
#define VM_SPTM_BOOT_RUNTIME_BLOBS_H
#include "macho_query.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word required_queries, optional_queries, appended, skipped;
    mapper_word count, descriptor;
    unsigned status, returned;
} sptm_boot_runtime_blobs_result;

typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_boot_runtime_blobs_state;
/* Optional state output describes normal internal-boundary registers only.
 * Caller-saved incidental values and SIMD remain unknown. No extra Bus access. */
int vm_sptm_boot_runtime_blobs_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_boot_runtime_blobs_result*,sptm_boot_runtime_blobs_state*);

/* Main-caller internal slice74A6C..74D38: required BootArgs range then
 * optional ExclaveOSIntegrityCatalog/ExclaveOSTrustCache ranges. Live inputs
 * are X20/X22 global pages, X28 phase pointer, X29 main FP and existing SP.
 * The range descriptors do not read or construct BootArgs/blob contents.
 */
int vm_sptm_boot_runtime_blobs_reference(const mapper_bus *, mapper_word entry,
    const mapper_word registers[31], mapper_word sp, mapper_word return_pc,
    unsigned profile, service_table_invoke_fn, void *,
    sptm_boot_runtime_blobs_result *);
int vm_sptm_boot_runtime_blobs_at_reference(const mapper_bus *,
    mapper_word image_base, mapper_word entry, const mapper_word registers[31],
    mapper_word sp, mapper_word return_pc, unsigned profile,
    service_table_invoke_fn, void *, sptm_boot_runtime_blobs_result *);
#endif
