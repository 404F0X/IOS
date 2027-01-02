#ifndef VM_SPTM_BOOT_ARGS_RETURN_H
#define VM_SPTM_BOOT_ARGS_RETURN_H
#include "sptm_io_ranges.h"
/* Function-ABI continuation only: actual retained RET75D54 state.
 * action12/13 use actual MRS word / MSR source value. No register defaults.
 * The actual custom word60EB0 is GEXIT00201400. Its separate frame callback
 * invokes the original source on this actor's handle, and returns its full
 * PC/SP/PSTATE projection. No default world result or replacement MMU exists.
 */
typedef struct {mapper_word pc,sp,pstate;} sptm_boot_args_world_frame;
typedef int (*sptm_boot_args_world_fn)(void*,mapper_word,mapper_word,
    const sptm_boot_args_world_frame*,sptm_boot_args_world_frame*);
int vm_sptm_boot_args_return_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, mapper_word *pstate,
    sptm_boot_args_world_fn,void*,sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
/* The three ordinary current-record stores after the constructor. This
 * short entry stops at 75DE8, before the following architecture writes. */
int vm_sptm_boot_cpu_fields(const mapper_bus *,mapper_word base,
    const sptm_boot_allocate_state *,sptm_io_ranges_result *,sptm_boot_allocate_state *);
#endif
