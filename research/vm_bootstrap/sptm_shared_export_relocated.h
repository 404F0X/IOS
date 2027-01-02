#ifndef VM_SPTM_SHARED_EXPORT_RELOCATED_H
#define VM_SPTM_SHARED_EXPORT_RELOCATED_H
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word physical_begin,physical_end,root,dense;
 unsigned status,returned;
} sptm_shared_export_result;
/* Actual76024..760EC suffix of75E14. Live X8/X19/X20 are caller inputs;
 * addresses and 16-byte metadata rows remain owned by this recipient Bus.
 * Stops before the760F0 CNTVCTSS_EL0 read with its caller frame still active. */
int vm_sptm_shared_export_state_at_reference(const mapper_bus*,mapper_word base,
 mapper_word entry,const sptm_boot_allocate_state*,unsigned profile,
 sptm_shared_export_result*,sptm_boot_allocate_state*);
#endif
