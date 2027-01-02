#ifndef VM_MONITOR_CPU_FIRST_H
#define VM_MONITOR_CPU_FIRST_H
#include "monitor_cpu_inventory.h"
#include "monitor_boot_recipient.h"
#include "monitor_cpu_pe.h"
#include "pmap_bootstrap_cpu_selection.h"

/* The last 0x70 bytes are a captured window, not sizeof(ml_topology_info_t).
 * The struct occupies 0x58 bytes, followed by arm64_eventi and 20 bytes
 * outside both objects. The two guest array pointers are already relocated. */
enum { VM_MONITOR_TOPOLOGY_INFO_BYTES=0x58 };
typedef struct {
    unsigned char cpus[10*0x78],clusters[2*0x48],info[0x70],config_correct;
} vm_monitor_cpu_seed;

typedef struct {
    vm_monitor_cpu_seed output;
    uint64_t subtree_bytes,missing,width;
    uint32_t visited,logical,physical,cluster,cluster_type;
    unsigned boot_cpu_selected,boot_cluster_selected,registration_pending;
    int status;
    vm_boot_cpu_options arguments;
} vm_monitor_cpu_first_result;

/* Independent ordinary row ABIs. Each completed row still has an external
 * registration boundary. None of these results represent online CPUs. */
typedef struct {
    vm_monitor_cpu_seed output;
    unsigned char offsets[16];
    vm_boot_topology_cursor cursor;
    unsigned affine_slots;
    int status;
} vm_monitor_cpu_rows_result;

typedef void (*vm_monitor_cpu_row_observer)(void *,const vm_monitor_cpu_seed *,
                                            const vm_boot_topology_cursor *);

int vm_monitor_cpu_projected_first(const unsigned char *,size_t,const vm_monitor_pe_result *,
                                   const vm_monitor_cpu_seed *,const vm_boot_cpu_options *,
                                   vm_monitor_cpu_first_result *,vm_boot_topology_cursor *,
                                   unsigned char offsets[16]);

/* A successful first row stays intact if a later row fails. The return value
 * describes the first row. Optional rows carry their own status. */
int vm_monitor_cpu_walk(vm_monitor_read,void *,uint64_t,uint64_t,
                        const vm_monitor_boot_recipient_result *,
                        const vm_monitor_cpu_inventory_result *,
                        const vm_monitor_cpu_seed *,vm_monitor_cpu_first_result *,
                        vm_monitor_cpu_rows_result *,vm_monitor_cpu_row_observer,void *);

/* Session path: consume the platform's lookup and skip results directly. */
int vm_monitor_cpu_from_pe(vm_monitor_read,void *,uint64_t,uint64_t,
                           const vm_monitor_boot_recipient_result *,const vm_monitor_pe_result *,
                           const vm_monitor_cpu_seed *,vm_monitor_cpu_first_result *,
                           vm_monitor_cpu_rows_result *,vm_monitor_cpu_row_observer,void *);

/* Independent XNU row ABI, using the copied AP command line. The first
 * completed row is the last observable state before external registration. */
int vm_monitor_cpu_first(vm_monitor_read,void *,uint64_t,uint64_t,
                         const vm_monitor_boot_recipient_result *,
                         const vm_monitor_cpu_inventory_result *,
                         const vm_monitor_cpu_seed *,vm_monitor_cpu_first_result *);
#endif
