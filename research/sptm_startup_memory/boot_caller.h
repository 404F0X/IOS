#ifndef SPTM_BOOT_CALLER_H
#define SPTM_BOOT_CALLER_H
#include "loader_regions.h"
struct boot_caller_services {
    void *context;
    int (*read)(void *,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,const void *,uint64_t);
    int (*find)(void *,uint64_t call_pc,uint64_t wrapper,uint64_t path,int32_t *,uint64_t *);
    int (*query)(void *,uint64_t call_pc,uint64_t node,uint64_t name,
                 uint64_t dt,uint64_t length,struct loader_property *);
};
struct boot_caller_result {
    uint64_t stop_pc,diagnostic_pc,format,property,detail,call_pc;
    uint64_t arguments[4];
};
/*73698..73914: actual DT seed consumption and BootKC-rs workspace source.
 *74efc..74f8c: actual BootArgs topOfKernelData -> firstAvail publication,
 *AVAILABLE/PHYS_SLIDE descriptors, bit3 and the four88770 arguments.
 * Missing real loader properties retain72858/947d4; no values are inferred.
 * Nonzero read/write/find/query callback completion faults propagate exactly,
 * stop_pc=0. Earlier successful writes persist. */
int sptm_boot_caller_resources(const struct boot_caller_services *,uint64_t,struct boot_caller_result *);
int sptm_boot_caller_layout_call(const struct boot_caller_services *,uint64_t,struct boot_caller_result *);
#endif
