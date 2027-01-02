#ifndef VM_MONITOR_CPU_INVENTORY_H
#define VM_MONITOR_CPU_INVENTORY_H
#include "monitor_regions.h"

enum vm_monitor_cpu_inventory_status {
    VM_CPU_INVENTORY_OK, VM_CPU_INVENTORY_ARGUMENT, VM_CPU_INVENTORY_READ,
    VM_CPU_INVENTORY_LAYOUT, VM_CPU_INVENTORY_HELPER,
    VM_CPU_INVENTORY_CPUS_ABSENT, VM_CPU_INVENTORY_CPUS_AMBIGUOUS,
    VM_CPU_INVENTORY_CAPACITY
};
enum vm_monitor_cpu_inventory_fields {
    VM_CPU_INVENTORY_NAME = 1, VM_CPU_INVENTORY_ID = 2,
    VM_CPU_INVENTORY_CLUSTER_ID = 4, VM_CPU_INVENTORY_CLUSTER_TYPE = 8,
    VM_CPU_INVENTORY_DEVICE_TYPE = 16, VM_CPU_INVENTORY_STATE = 32,
    VM_CPU_INVENTORY_NAME_TRUNCATED = 64,
    VM_CPU_INVENTORY_CLUSTER_TYPE_TRUNCATED = 128,
    VM_CPU_INVENTORY_DEVICE_TYPE_TRUNCATED = 256,
    VM_CPU_INVENTORY_STATE_TRUNCATED = 512,
    VM_CPU_INVENTORY_REG = 1024
};
typedef struct {
    uint64_t node, cpu_id, cluster_id, reg;
    uint64_t name_bytes, cluster_type_bytes, device_type_bytes, state_bytes;
    unsigned fields, online_state; /* online_state = 0: unknown, always. */
    char name[64], cluster_type[64], device_type[64], state[64];
} vm_monitor_cpu_inventory_row;
typedef struct {
    uint64_t tree, tree_bytes, cpus, cpus_end, cpus_matches, declared_children, completed;
    uint64_t reads, bytes, dt_reads, dt_stop, missing, width;
    unsigned status, memory_status, dt_status;
} vm_monitor_cpu_inventory_result;

/* Read-only direct-child inventory of the single root /cpus node. This is
 * ordinary ADT declaration data, with no CPU-online inference. No guest write
 * reaches physical. Text buffers preserve property bytes (including embedded
 * NULs), with separate original lengths and explicit truncation flags.
 * tree_bytes is the known serialized extent, never reservation padding.
 * Missing optional properties leave their presence bits clear. Insufficient
 * row capacity reports declared_children and preserves completed rows.
 * Existing SecureDT property/skip helpers use private diagnostic scratch.
 * physical/context can be vm_monitor_published_read and its publication.
 */
int vm_monitor_cpu_inventory(vm_monitor_read physical, void *context,
    uint64_t count_pa, uint64_t rows_pa, uint64_t tree_va, uint64_t tree_bytes,
    vm_monitor_cpu_inventory_row *rows, size_t capacity,
    vm_monitor_cpu_inventory_result *result);
#endif
