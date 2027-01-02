#ifndef VM_PMAP_BOOTSTRAP_FEATURES_H
#define VM_PMAP_BOOTSTRAP_FEATURES_H
#include "pmap_bootstrap_asid.h"
#define PMAP_BOOTSTRAP_MMFR1_TEST_MASK UINT64_C(0x00000f0000000000)
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word tested_field,feature_flag,parser_calls,parser_returns,avail_after;
 unsigned status,returned,field_known,native_bootstrap_returned;
} pmap_bootstrap_features_result;
/* Original8141D70 through8141E54, ending before the unproduced outer saved
 * Frame restore8141E58. Action8 requests D5380728; this software contract
 * admits only MASK's tested field. All other MMFR1 fields remain unknown
 * and are discarded by the original TST/CSET before any observation.
 * Parser closure covers the actual inherited empty command line. Numeric/
 * string BootArgs paths remain strict; no successful parser service exists. */
int vm_pmap_bootstrap_features_reference(const mapper_bus*,mapper_word entry,
 const mapper_word x[31],mapper_word sp,const mapper_word q[64],
 mapper_word nzcv,unsigned profile,pmap_bootstrap_features_result*,pmap_steal_mapping_state*);
#endif
