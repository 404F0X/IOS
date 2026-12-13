#ifndef VM_PMAP_BOOTSTRAP_ASID_H
#define VM_PMAP_BOOTSTRAP_ASID_H
#include "pmap_bootstrap_virtual.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word bitmap,asid_count,initialized_words,reserved_bits_cleared,cpu_word;
 unsigned status,returned,count_known;
} pmap_bootstrap_asid_result;
/* Original8141C88 ASID continuation. Raw X24 is consumed unchanged; a
 * caller must retain its actual8141BCC producer, not normalize the frame.
 * Action8 at8141D70 requests raw wordD5380728 (ID_AA64MMFR1_EL1).
 * Missing CPU input is strict. This finite closure does not infer features. */
int vm_pmap_bootstrap_asid_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,const mapper_word q[64],
 mapper_word nzcv,unsigned profile,pmap_bootstrap_asid_result*,pmap_steal_mapping_state*);
#endif
