#ifndef ANE_MMU_RUNTIME_SYNC_H
#define ANE_MMU_RUNTIME_SYNC_H
#include "mmu_runtime_device_mapper.h"

enum { RUNTIME_SYNC_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    mapper_word value,stop,missing,width,object,observed,desired;
    mapper_word reads,writes,cas_attempts,daif;
    unsigned status,returned,observed_valid,cas_stored;
} runtime_sync_result;

/* Actual 9A97C signal/post operation, not a mutex-acquisition return service.
 * Executes its plain 64-bit CAS(0,1). Old values 0..3 take the complete fast
 * return with W0=20001; pointer-bearing states stop at 9A9BC before entering
 * the contended scheduler path. A caller must explicitly select serialized
 * single-PE execution: no concurrent writer can interleave read/write.
 *
 * read/write are the existing same-Bus callbacks; a failed access must have
 * no effect. Earlier successful writes remain committed. No DAIF/PAC/fence
 * event exists on this fast path; DAIF is returned unchanged. Stack/GPR
 * save/restore is covered by original-word execution, not this RAM API.
 * status: 0=returned,1=missing read,2=missing write,4=unsupported/invalid.
 * Nonzero status leaves returned=0 and gives the exact stop instruction.
 */
int runtime_sync_reference(const mapper_bus *,mapper_word object,
    mapper_word return_pc,mapper_word daif,unsigned execution_profile,
    runtime_sync_result *);
#endif
