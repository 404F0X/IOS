#ifndef VM_SPTM_XNU_SLIDE_H
#define VM_SPTM_XNU_SLIDE_H

#include "sptm_io_ranges.h"

/* Same-KC arm_slide_rebase_and_sign_image prefix and chained-fixup scan,
 * A8C8010..A8C807C, A8C8098..A8C8498 and the page/segment loop A8C84A0..8528.
 * runtime_base is the runtime address corresponding to linked
 * FFFFFE0000000000. ADRP-derived addresses use that base; MOV/MOVK constants
 * retain their actual linked values. Entry and every reported PC are runtime
 * addresses. The 64-bit magic branch scans its own load commands, segment
 * names, chained-start metadata and pointer chains. A8C8080 (32-bit magic
 * fallback) remains strict. A8C849C is a slice boundary immediately after
 * the first fixup STR; no function return is manufactured.
 * Action17 executes PACIBSP with operand LR and in/out modifier SP/signed LR.
 * Pointer signing uses action21=PACIA1716,22=PACIB1716,31=PACDA X17,X16,
 * 32=PACDB X17,X16: operand=X16 modifier; *value=X17 pointer on input and
 * signed X17 on output. The provider executes each actual bound instruction
 * on its own CPU. An unavailable action stops at its original PC/word.
 * All stack, guard and header bytes come from the caller's own live Bus. */
int vm_sptm_xnu_slide_reference(const mapper_bus *, mapper_word runtime_base,
    mapper_word entry, const sptm_boot_allocate_state *, sptm_io_ranges_result *,
    sptm_boot_allocate_state *);

/* Additive same-state continuation through the remaining fixup loop and
 * A8C852C..A8C85C8. Each instruction checks the budget before execution:
 * budget0 retires zero instructions and returns checkpoint status6 at entry,
 * missing=width=0. *steps counts retired instructions, including a real BL
 * before its status4 pending-callee stop. Failed actions/accesses and
 * unsupported instructions do not retire. The original API still stops849C.
 * BL85C8 stops at runtime_base+A8C8880 with LR=runtime_base+A8C85CC;
 * its frame includes X0..7 and the two zero stack arguments. No callee is
 * simulated. The post-callee block85CC..8608 is also implemented.
 * Without the caller's saved-slot provenance, LDP85EC stops status5,
 * missing33/width0 before touching its slots. */
int vm_sptm_xnu_slide_bounded_reference(const mapper_bus *, mapper_word runtime_base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word step_limit,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps);

/* caller_saved_known_mask is the own caller mask at the original A8C8010
 * entry, not the current mask after the function has overwritten registers.
 * Only restored X19..30 bits are consumed. Values are read from the own Bus.
 * RETAB uses action18: operand=signed LR, *value=SP in/actual return PC out. */
int vm_sptm_xnu_slide_bounded_with_saved_known_reference(const mapper_bus *,
    mapper_word runtime_base, mapper_word entry, const sptm_boot_allocate_state *,
    mapper_word step_limit, mapper_word caller_saved_known_mask,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps);

#endif
