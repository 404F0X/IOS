#ifndef VM_SPTM_BOOT_POST_CTRR_H
#define VM_SPTM_BOOT_POST_CTRR_H
#include "macho_query.h"
typedef struct {
    service_table_call pending;
    mapper_word value,stop,missing,width,reads,writes,actions;
    mapper_word first_avail,available_pages,physical_slide_pages;
    mapper_word descriptor_calls,descriptors_completed,count,descriptor,queries,old_phase;
    mapper_word layout_arguments[4];
    unsigned status,returned;
} sptm_boot_post_ctrr_result;
/* Actual74EFC..74F90: copy BootArgs.topOfKernelData toA51A8, append the two
 * real descriptors, required TXM-ro query, serialized LDSETL#8 and actual
 *74F8C ->88770 pending dispatch. Profile7 is the explicit single-PE Bus ABI.
 * X21/X28 remain caller inputs; no incidental original Frame is required.
 */
int vm_sptm_boot_post_ctrr_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
    unsigned profile,service_table_invoke_fn,void *,sptm_boot_post_ctrr_result *);
/* Relocated base; profile8 uses descriptor/debug original PAuth callbacks.
 * The same raw BootArgs/phase/count/caller dependencies remain explicit. */
int vm_sptm_boot_post_ctrr_at_reference(const mapper_bus *,mapper_word image_base,
    mapper_word entry,const mapper_word registers[31],mapper_word sp,
    mapper_word return_pc,unsigned profile,service_table_invoke_fn,void *,
    sptm_boot_post_ctrr_result *);
#endif
