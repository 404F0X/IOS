#ifndef VM_SPTM_BOOT_ARGS_STATE_H
#define VM_SPTM_BOOT_ARGS_STATE_H
#include "sptm_io_ranges.h"

/* Actual75D50 BL75E14 or an explicitly retained constructor PC. The caller
 * supplies its own typed CPU/stack/RAM. No constructor inputs are patched.
 * boundary760F0 stops before CNTVCTSS_EL0; returned is set only after RETAB.
 * MRS action12: operand=original word. PAC/RETAB actions17/18: operand=LR,
 * initial value=SP. LDAPR uses the admitted single-PE synchronous RAM Bus.
 * Unknown callees preserve the actual BL, arguments and next LR as pending.
 * Link io_ranges,debug_header,shared_export_relocated and physical_record_va.
 */
int vm_sptm_boot_args_state_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word boundary,
    sptm_io_ranges_result *, sptm_boot_allocate_state *);

/* Metadata from this actor's retained75D50 input, never replacement values.
 * The actual BL75D50 and PACIBSP75E24 produce a known saved LR. All other
 * callee-save slot tags come from entry_known_mask. The retained64-byte
 * frame is read through Bus, and RETAB authenticates its actual saved LR.
 * MRS760F0 requires action12 with operand D53BE0C9; no default counter.
 */
typedef struct {
    mapper_word entry_sp,entry_known_mask;
    unsigned entry_sp_known;
} sptm_boot_args_entry_tags;
int vm_sptm_boot_args_tail_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *, const sptm_boot_args_entry_tags *,
    sptm_io_ranges_result *, sptm_boot_allocate_state *);
#endif
