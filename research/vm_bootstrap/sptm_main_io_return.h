#ifndef VM_SPTM_MAIN_IO_RETURN_H
#define VM_SPTM_MAIN_IO_RETURN_H
#include "sptm_boot_region_transition.h"

/* Actual main74FC4..75084 after the I/O caller's own RETAB. No outer saved
 * register, stack or BootArgs value is supplied: X22 and all live caller
 * registers must be inherited from this actor's frame. Stops before75088
 * with status0, returned0; this is a main continuation, not a function RET.
 *
 * required_dt_service executes actual72858, including its required-name,
 * lookup-status and 16-byte-size checks and original diagnostic branches.
 * physical_to_virtual_service executes actual872B0, including its own phase,
 * range search and fallback. Both use the boot_region_transition service ABI:
 * input X30 is the actual BL return PC; successful service must return via
 * that own LR, report returned1/stop=LR, and preserve the caller's active SP
 * and callee-saved state. The service's full live output state is inherited;
 * its PAC/actions and accesses are counted. Diagnostic/strict child results
 * propagate with the deepest pending call and frame, never a synthetic value.
 * NULL services stop4 at the real72858/872B0 call with actual LR/arguments.
 * Services may be shared adapters; neither is a successful-query provider.
 *
 * Six required names are loaded by their real ADRs: CL4-entry/rx/virt and
 * TXM-entry/ro/virt. The49 main words publish BootArgs+1A8,586E0,586E8.
 * Unknown consumed GPR/SP stops5; Bus failures stop1/2, unimplemented PCs4.
 * No SIMD state or PAC instruction is consumed in these49 main words.
 * Raw instruction fileoff=(pc-base)-4000. Dynamic base is the linked S slide.
 */
int vm_sptm_main_io_return_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *,
    sptm_boot_region_service_fn required_dt_service,
    sptm_boot_region_service_fn physical_to_virtual_service,
    sptm_io_ranges_result *, sptm_boot_allocate_state *);
#endif
