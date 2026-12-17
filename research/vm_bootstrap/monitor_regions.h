#ifndef VM_MONITOR_REGIONS_H
#define VM_MONITOR_REGIONS_H
#include "monitor_image_catalog.h"

/* Read-only view of the saved monitor's published 24-byte region records.
 * Count and first record locations come from the producer's physical reads. */
typedef struct {
    uint64_t physical, virtual_base, size;
} vm_monitor_region;
typedef struct {
    vm_monitor_read physical;
    void *context;
    vm_monitor_region *rows;
    uint64_t count, reads, bytes, missing, width;
    enum { VM_REGION_OK, VM_REGION_PHYSICAL, VM_REGION_ABSENT,
           VM_REGION_AMBIGUOUS, VM_REGION_LAYOUT, VM_REGION_STORAGE } status;
} vm_monitor_regions;
int vm_monitor_regions_open(vm_monitor_regions *,vm_monitor_read,void *,
                            uint64_t count_pa,uint64_t first_pa);
void vm_monitor_regions_close(vm_monitor_regions *);
int vm_monitor_region_location(vm_monitor_regions *,uint64_t,size_t,uint64_t *);
int vm_monitor_region_read(void *,uint64_t,void *,size_t);
#endif
