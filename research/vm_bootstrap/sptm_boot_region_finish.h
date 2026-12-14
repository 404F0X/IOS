#ifndef VM_SPTM_BOOT_REGION_FINISH_H
#define VM_SPTM_BOOT_REGION_FINISH_H
#include "sptm_boot_region_transition.h"

/* Each mask is this actor's actual corresponding prologue input mask:
 * writer877A8, retype87B68, helper729F8. PACIBSP must already have made
 * the saved LR known; no other saved carrier is promoted to known.
 * helper_return_pc is the actual729F8 input LR, retained by the caller.
 */
typedef struct {
    mapper_word writer_known_mask,retype_known_mask,helper_known_mask;
    mapper_word helper_return_pc;
} sptm_boot_region_finish_tags;

typedef struct {
    sptm_boot_region_service_fn permissions;       /*877A8*/
    sptm_boot_region_service_fn restrict_pages;    /*8789C*/
    sptm_boot_region_service_fn physical_record_va;/*8D558*/
    sptm_boot_region_service_fn ctrr_setup;        /*788B4*/
    sptm_boot_region_service_fn ctrr_region;       /*790A8*/
    sptm_boot_region_service_fn ctrr_finish;       /*791D4*/
} sptm_boot_region_finish_services;

/* Continuation of the actor's live877A8/87B68/729F8 frames. Entry87840,
 * 87D24 or72A1C; no prologue is replayed. Subsequent pages execute their
 * real metadata store/translation/BL877A8. NULL services retire the real
 * BL and preserve exact pending arguments and LR; no pages are skipped.
 * Services have the transition.h same-Bus state ABI and must actually
 * return through their input X30/SP or preserve their deepest strict state.
 * Actions:11 barriers/raw word,12 MRS/raw word,13 MSR/actual X8,
 * 14 TLBI/raw word,18 RETAB/operand LR/initial*out SP/actual return PC.
 * LDAPR/LDSETL use the same single-PE synchronous Bus; LDSETL records its
 * actual read/store followed by action11(raw word), as the caller model.
 * Unknown registers=5, action=3, read/write=1/2, uncovered PC/pending=4.
 * Only the actual helper RETAB sets returned=1, status=0.
 */
int vm_sptm_boot_region_finish_reference(const mapper_bus *,mapper_word base,
    mapper_word entry,const sptm_boot_allocate_state *,
    const sptm_boot_region_finish_tags *,const sptm_boot_region_finish_services *,
    sptm_io_ranges_result *,sptm_boot_allocate_state *);

/* Dedicated877A8 writer return. Only entry87840 is admitted; executes the
 * same six words87840..87854 and actually authenticates RETAB to87D24.
 * Returns status0/returned1 there without executing the retype loop.
 * writer_caller_known_mask is the actor's actual877A8 prologue input mask.
 * This API does not change the enclosing finish API's helper-only return.
 */
int vm_sptm_boot_region_writer_return_reference(const mapper_bus *,mapper_word base,
    mapper_word entry,const sptm_boot_allocate_state *,
    mapper_word writer_caller_known_mask,sptm_io_ranges_result *,
    sptm_boot_allocate_state *);
#endif
