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

#endif
