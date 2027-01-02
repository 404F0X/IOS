#ifndef VM_MONITOR_IMAGE_ARGS_H
#define VM_MONITOR_IMAGE_ARGS_H
#include "sptm_boot_allocate.h"
typedef struct {
    service_table_call pending;
    mapper_word stop, missing, width, reads, writes, actions, query_count;
    mapper_word properties[3];
    unsigned status;
} monitor_image_args_result;
/* Ordinary75EFC..76024 continuation. Calls the existing real72858/DT C
 * implementation; every action remains the caller's established provider.
 * X19 is inherited and preserved, never replaced by the earlier75E48 value.
 * No successful service result is supplied by this component. */
int vm_monitor_image_args(const mapper_bus *, mapper_word base,
                          const sptm_boot_allocate_state *,
                          monitor_image_args_result *, sptm_boot_allocate_state *);
#endif
