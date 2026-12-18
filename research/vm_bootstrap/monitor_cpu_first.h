#ifndef VM_MONITOR_CPU_FIRST_H
#define VM_MONITOR_CPU_FIRST_H
#include "monitor_cpu_inventory.h"
#include "monitor_boot_recipient.h"

/* One target layout. The CPU and cluster guest pointers are already
 * relocated in the supplied info declaration. No array is synthesized. */
typedef struct {
    unsigned char cpus[10*0x78],clusters[2*0x48],info[0x70],config_correct;
} vm_monitor_cpu_seed;

typedef struct {
    vm_monitor_cpu_seed output;
    uint64_t subtree_bytes,missing,width;
    uint32_t visited,logical,physical,cluster,cluster_type;
    unsigned boot_cpu_selected,boot_cluster_selected,registration_pending;
    int status;
} vm_monitor_cpu_first_result;

/* Independent XNU row ABI, using the default full software mask. The first
 * completed row is the last observable state before external registration. */
int vm_monitor_cpu_first(vm_monitor_read,void *,uint64_t,uint64_t,
                         const vm_monitor_boot_recipient_result *,
                         const vm_monitor_cpu_inventory_result *,
                         const vm_monitor_cpu_seed *,vm_monitor_cpu_first_result *);
#endif
