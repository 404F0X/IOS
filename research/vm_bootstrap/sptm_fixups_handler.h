#ifndef VM_SPTM_FIXUPS_HANDLER_H
#define VM_SPTM_FIXUPS_HANDLER_H
#include "sptm_fixups_complete.h"

/* Live request dispatch at60320 and the authenticated76248..76280 prologue.
 * Action24 executes actual60320 BLRAAZ X11 on the retained provider CPU:
 * operand=signed X11, *value=current SP in/actual branch PC out. The C state
 * receives the instruction-produced LR60324; only an actual target76248 is
 * dispatched here. Any other authenticated target stops4 at that target.
 * No request table value, authentication result or handler target is supplied.
 * Action17 PACIBSP: operand=LR, *value=SP in/signed LR out.
 *
 * Entry76248..76280 can resume an already authenticated own handler frame.
 * The real BL76280 retires, writes LR76284 and records pending884C8; no callee
 * or successful return is provided. The phase-bit16 alternative stops762C4.
 * Unknown consumed GPR/SP stops5 (missing=register/31, width8). Opaque GPR
 * spills preserve raw carriers and their existing known tags. Failed Bus
 * reads/writes/actions stop1/2/3; other unimplemented PCs stop4. Budget0
 * retires nothing; exhaustion stops6 at the actual next PC, missing=width=0.
 * Only retired instructions count toward *steps. Actions count attempts;
 * reads/writes count successful accesses. Raw fileoff=(pc-base)-0x4000.
 */
int vm_sptm_fixups_handler_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word limit,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps);
#endif
