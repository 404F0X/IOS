#ifndef VM_MONITOR_BOOT_CPU_H
#define VM_MONITOR_BOOT_CPU_H
#include "monitor_physical_slots.h"

typedef struct {
    uint64_t count_pa, rows_pa, args, current_record, tree_bytes;
} vm_monitor_boot_cpu_options;

enum vm_monitor_boot_cpu_status {
    VM_BOOT_CPU_OK, VM_BOOT_CPU_SLOT_ABSENT, VM_BOOT_CPU_SLOT_AMBIGUOUS,
    VM_BOOT_CPU_NODE_ABSENT, VM_BOOT_CPU_NODE_AMBIGUOUS, VM_BOOT_CPU_ID_ABSENT,
    VM_BOOT_CPU_READ, VM_BOOT_CPU_LAYOUT, VM_BOOT_CPU_DT_HELPER,
    VM_BOOT_CPU_SLOTS, VM_BOOT_CPU_ARGUMENT
};
enum vm_monitor_boot_cpu_fields {
    VM_BOOT_CPU_ID = 1, VM_BOOT_CPU_STATE = 2, VM_BOOT_CPU_NAME = 4,
    VM_BOOT_CPU_STATE_TRUNCATED = 8, VM_BOOT_CPU_NAME_TRUNCATED = 16
};

typedef struct {
    vm_monitor_physical_slots_result slots;
    uint64_t record, slot, slot_matches, affinity, ordinal;
    uint64_t tree, tree_bytes, cpus, node, cpu_id, cpu_nodes, node_matches;
    uint64_t name_bytes, state_bytes, reads, bytes, dt_reads, dt_stop, missing, width;
    unsigned status, memory_status, dt_status, fields;
    char name[64], state[32];
} vm_monitor_boot_cpu_result;

/* physical may be vm_monitor_published_read with its live publication as ctx.
 * current_record is an explicit caller observation; this reader performs no
 * special-register operation. tree_bytes is the caller's known readable tree
 * extent, never an instruction to supply reservation padding. Output slots
 * are caller-owned scratch, and unmatched/partial results retain their status.
 * The diagnostic DT ABI has private query strings/stack/bounds; only tree
 * bytes reach the physical reader and no guest store is issued.
 */
int vm_monitor_boot_cpu(vm_monitor_read physical, void *ctx,
    const vm_monitor_boot_cpu_options *, struct vm_monitor_slot *, size_t capacity,
    vm_monitor_boot_cpu_result *);
#endif
