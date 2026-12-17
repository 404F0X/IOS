#ifndef VM_MONITOR_KERNEL_COPY_H
#define VM_MONITOR_KERNEL_COPY_H
#include "monitor_regions.h"
#include "arm_vm_handoff.h"

enum vm_monitor_kernel_copy_stage {
    VM_KERNEL_COPY_REGIONS=1,VM_KERNEL_COPY_COPY,VM_KERNEL_COPY_DONE
};
typedef struct {
    arm_vm_handoff_result copy;
    uint64_t regions,boot,args,reads,bytes,missing,width;
    uint64_t recipient_reads,recipient_writes;
    unsigned stage,memory_status;
    int component_status;
} vm_monitor_kernel_copy_result;

/* boot/args are the retained monitor-exit X1/X2, explicitly supplied to the
 * existing COPY interior ABI as X20/X21. Source bytes are physically read on
 * demand through the region table. recipient owns destination globals and
 * software stack, including memcpy's saved FP/LR. sp/fp are explicit software
 * ABI inputs. Source reads never fall back to recipient memory on a hole.
 * This executes 814F6D8..814F730 only. The r2 trailer is caller-supplied bytes;
 * neither copied numbers nor success admit hardware memory or a world switch.
 * Return component_status (-1 invalid input, otherwise region/copy status).
 * Compile with monitor_regions.c and arm_vm_handoff.c. */
int vm_monitor_kernel_copy(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t boot,uint64_t args,
    const mapper_bus *recipient,uint64_t sp,uint64_t fp,
    vm_monitor_kernel_copy_result *result);
#endif
