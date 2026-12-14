#ifndef VM_SPTM_IO_RANGES_H
#define VM_SPTM_IO_RANGES_H
#include "macho_query.h"
#include "sptm_boot_allocate.h"
typedef struct {
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions;
 mapper_word source,source_bytes,io_ranges,io_count;
 unsigned status,returned;
} sptm_io_ranges_result;
/* Same explicit-base and profile8 signing/return contract as debug_header.
 * Base also rebases all nested DT helper calls; no pointer values or raw
 * descriptor words are guessed or generically rewritten. */
int vm_sptm_io_ranges_at_reference(const mapper_bus*,mapper_word image_base,
 mapper_word entry,const mapper_word registers[31],mapper_word sp,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 sptm_io_ranges_result*);
int vm_sptm_io_ranges_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 unsigned profile,service_table_invoke_fn,void*,sptm_io_ranges_result*);
/* Live profile8 continuation at8A004,8A0F8 or the SART lookup at7A604.
 * The latter visits arm-io via722F4, then returns the 72440 lookup result
 * for arm-io/sart-ans at7A630, before the caller's comparison.
 * Resume at7A630 to issue the missing-node diagnostic or to read the
 * sart-version property and publish it before the next lookup at7A684.
 * The original DT traversal,
 * property lookup and private frames execute on this Bus; strcmp reuses
 * the real debug-header helper. All nested PACIBSP/RETAB use actions17/18.
 * PACIA8A224 uses existing action21 (operand=X16,initial*out=X17).
 * Allocation87334, qsort6D014 and diagnostics remain real pending calls.
 * Volatile GPRs0..17/NZCV after opaque strcmp are unknown except returned
 * X0 and action-observed signed LR. Callee-save knownness is retained.
 * No vector state is exported. Status5 identifies an unknown consumed
 * register (31=SP,32=NZCV); failed nested accesses preserve their live frame.
 */
/* Execute property lookup726A0 on the live stack until its actual input
 * X30 return PC. All arguments are consumed from input known bits. */
int vm_sptm_io_property_state_reference(const mapper_bus *, mapper_word base,
 const sptm_boot_allocate_state *input, sptm_io_ranges_result *,
 sptm_boot_allocate_state *out);
int vm_sptm_io_lookup_state_reference(const mapper_bus *, mapper_word base,
 const sptm_boot_allocate_state *input, sptm_io_ranges_result *,
 sptm_boot_allocate_state *out);
int vm_sptm_io_ranges_state_at_reference(const mapper_bus*,mapper_word base,
 mapper_word entry,const sptm_boot_allocate_state *input,
 sptm_io_ranges_result*,sptm_boot_allocate_state *out);
#endif
