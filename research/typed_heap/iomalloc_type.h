#ifndef RECOVERED_IOMALLOC_TYPE_H
#define RECOVERED_IOMALLOC_TYPE_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"
typedef struct {
    mapper_word value,stop,missing,width,reads,actions,view,zone,stats;
    mapper_word selected_zone,allocation_flags,allocation_size;
    service_table_call pending;
    unsigned status,returned;
} iomalloc_type_result;
/* Full KC VAs: IOMallocTypeImpl@85ECCDC or external@8027108.
 * flags is the explicit W1 input only for the external entry. return_pc is
 * the real caller's LR, not a supplied allocation result. Accesses and MRS
 * must use this Bus. MAPPER_MRS operand is raw D538D08B (TPIDR_EL1).
 * No missing view/zone/stats byte is implicitly zero. Missing actual callees
 * preserve their target, arguments and return PC in pending. Status follows
 * mapper_bus (1 read,3 action,4 callee); 5 is an invalid entry with no access.
 * C models function-ABI effects; raw target checks cover stack/PAC boundary.
 */
int iomalloc_type_reference(const mapper_bus*,mapper_word entry,mapper_word view,
    mapper_word flags,mapper_word return_pc,service_table_invoke_fn,void*,
    iomalloc_type_result*);
#endif
