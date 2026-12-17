#ifndef VM_MONITOR_KERNEL_CONFIG_H
#define VM_MONITOR_KERNEL_CONFIG_H
#include "monitor_regions.h"
#include "libsptm_initialize.h"

enum vm_monitor_kernel_config_stage {
    VM_KERNEL_CONFIG_REGIONS = 1,
    VM_KERNEL_CONFIG_INITIALIZE,
    VM_KERNEL_CONFIG_DONE
};
typedef struct {
    libsptm_initialize_result initialize;
    uint64_t regions, source, reads, bytes, missing, width;
    uint64_t output_writes, output_bytes;
    unsigned stage, memory_status, published;
    int component_status;
} vm_monitor_kernel_config_result;

/* Read-only monitor source, separate writable XNU recipient. count_pa and
 * rows_pa are physical anchors; args is the published virtual Args carrier.
 * The existing 814F824 libsptm ABI consumes Args+D0 through region translation.
 * recipient->write receives the original PCs and kernel global VAs. Its read,
 * physical and action callbacks are unused; no output memory is synthesized.
 * Source holes and destination failures retain the exact child stop and
 * partial stores. published becomes 1 only after the child's final ready
 * store succeeds. No boot-copy, timer, or monitor-memory write is performed.
 * Return component_status: -1 invalid input, otherwise the region-open or
 * libsptm status (stage identifies which). On success initialize.value is
 * the existing callee's return value; initialize.stop is 814F82C. */
int vm_monitor_kernel_config(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t args,
    const mapper_bus *recipient,vm_monitor_kernel_config_result *result);
/* Read the already-copied AP object at its kernel VA using the same
 * 814F824 ABI. No second translation or monitor fallback on a hole. */
int vm_monitor_kernel_config_local(vm_monitor_read,void *,uint64_t args,
    const mapper_bus *recipient,vm_monitor_kernel_config_result *result);
#endif
