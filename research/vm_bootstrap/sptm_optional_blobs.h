#ifndef VM_SPTM_OPTIONAL_BLOBS_H
#define VM_SPTM_OPTIONAL_BLOBS_H
#include "macho_query.h"

typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word queries,appended,skipped,count,descriptor;
 unsigned status,returned;
} sptm_optional_blobs_result;

typedef struct {
 mapper_word x[31],known_mask,sp,nzcv;
 unsigned sp_known,nzcv_known;
} sptm_optional_blobs_state;
/* Optional state output describes normal internal-boundary registers only.
 * Caller-saved incidental values and SIMD remain unknown. No extra Bus access. */
int vm_sptm_optional_blobs_state_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_optional_blobs_result*,sptm_optional_blobs_state*);

/* Internal main-caller slice S+74664..S+74A6C. Profile7 is inactive PAuth,
 * opaque returns and a serialized single-PE Normal-RAM software domain.
 * Status0/stop74A6C is an internal boundary, not a function return.
 * X20/X22=global pages, X28=phase address, X29=original main FP; SP is
 * the main function's existing SP. Node/wrapper/count/phase are inputs.
 * Only real stores initialize descriptor fields; blob contents are unread.
 */
int vm_sptm_optional_blobs_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_optional_blobs_result*);
int vm_sptm_optional_blobs_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_optional_blobs_result*);
#endif
