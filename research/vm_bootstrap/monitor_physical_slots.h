#ifndef VM_MONITOR_PHYSICAL_SLOTS_H
#define VM_MONITOR_PHYSICAL_SLOTS_H
#include "monitor_regions.h"
#include "monitor_slots.h"

enum vm_monitor_physical_slots_stage {
    VM_PHYSICAL_SLOTS_REGIONS = 1,
    VM_PHYSICAL_SLOTS_PUBLICATION,
    VM_PHYSICAL_SLOTS_RECORDS,
    VM_PHYSICAL_SLOTS_DONE
};

typedef struct {
    uint64_t regions, table, count, completed;
    uint64_t reads, bytes, missing, width, last_address, last_value;
    unsigned stage, memory_status;
    int component_status;
} vm_monitor_physical_slots_result;

/* args is the saved SPTM Args carrier. Follow its actual +150 pointer/+158
 * count publication, translating only through physically read region rows.
 * Output records are preallocated slots, not a list of running processors.
 * On failure only the first completed records are valid. A slot decoder -2
 * with memory_status==0 and last_value<438 identifies an invalid table word;
 * otherwise missing/width preserve the region reader's exact dependency.
 */
int vm_monitor_physical_slots(vm_monitor_read physical, void *context,
    uint64_t count_pa, uint64_t rows_pa, uint64_t args,
    struct vm_monitor_slot *out, size_t capacity,
    vm_monitor_physical_slots_result *result);
#endif
