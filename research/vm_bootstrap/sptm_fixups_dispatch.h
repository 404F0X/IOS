#ifndef VM_SPTM_FIXUPS_DISPATCH_H
#define VM_SPTM_FIXUPS_DISPATCH_H
#include "sptm_io_ranges.h"

/* Fixed T8132 request dispatcher, entered on the own live GXF frame at60938
 * or8EE70. Executes the state/event table and actual authenticated route,
 * ordinary6021C stack switch,8EFC8 decoder and602CC argument restore.
 * It stops status4 BEFORE60320 BLRAAZ X11; neither authentication nor the
 * selected request handler has executed. No table/function value is supplied.
 *
 * Actions count attempts; reads/writes count successful Bus accesses:
 * 12 MRS: operand=actual instruction word, *value=read value out.
 * 13 MSR: PC binds instruction. *value initially=current C active SP.
 *    SPSel6022C: operand=0; provider synchronizes that old active SP, executes
 *    the actual MSR and returns the newly selected known active SP in *value.
 *    DAIF6031C: operand=X8; provider may synchronize current SP before actual
 *    MSR; output is unused. Missing/unprovided architectural inputs reject.
 * 17 PACIBSP: operand=LR, *value=SP in/signed LR out.
 * 22 AUTIBSP: existing sptm_boot_regions action22, operand=LR,
 *    *value=SP in/authenticated LR out (8F0D0 does not branch).
 * 23 BRAA: existing authenticated register-branch protocol, operand=X23,
 *    *value=X8 modifier in/actual target out.8EC5C preserves ADR-produced LR.
 * The ordinary route contains no RETAB before60320; later RETAB remains the
 * existing action18 contract and is outside this component.
 *
 * Raw opaque spill carriers do not become known on STP. The matching decoder
 * LDP restores the prologue's actual tags; entering mid-decoder without that
 * local spill provenance clears FP/LR tags, stopping at consumed unknown LR.
 * Other successful Bus loads produce known values. Unknown GPR/SP/NZCV
 * consumption stops5 (missing=register,31=SP,32=NZCV); unimplemented PCs stop4.
 * Diagnostic/unsupported BL/BLR retires with actual LR and pending arguments.
 * The permission-denied block8EBD0..8EC1C prepares its original diagnostic,
 * retires BL94A64 (LR8EC20), and stops4 at that still-unexecuted callee.
 * Budget0 retires nothing; budget exhaustion stops6 at the actual next PC,
 * missing=width=0. Unsupported/bus-failed instructions do not retire.
 * Source raw binding: firmware file offset=(pc-base)-0x4000.
 */
int vm_sptm_fixups_dispatch_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word limit,
    sptm_io_ranges_result *, sptm_boot_allocate_state *, mapper_word *steps);
#endif
