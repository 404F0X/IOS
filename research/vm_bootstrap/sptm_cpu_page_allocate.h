#ifndef VM_SPTM_CPU_PAGE_ALLOCATE_H
#define VM_SPTM_CPU_PAGE_ALLOCATE_H
#include "sptm_boot_allocate.h"
/* Complete actual 87334 for normal CPU allocations: W0=1,2,0x0A,0x22,0x23,
 * W1=1, W2=2; input X30 is the real caller LR. Profile8 throughout.
 * Each dependency consumes/exports its live frame on the same Bus. No
 * successful service return is supplied to the original allocator API.
 *
 * Bus actions, all strict when declined:
 *   17 PACIBSP / 18 RETAB: operand=LR, *value initially SP;
 *      provider returns the signed LR / authenticated next PC in *value.
 *   11: operand=bound instruction word, *value initially zero. Includes
 *      LDADDH87918 (78380109, admission only; C performs serialized 2B
 *      read/write), DSB87824/8792C (D5033A9F), DSB87840/87994
 *      (D5033B9F), ISB87844/87998 (D5033FDF).
 *   20: actual metadata-selected TLBI/SYS, operand=X9; instruction is
 *      identified by PC. The provider owns issue and completion policy.
 *
 * Result uses the allocator API's status/pending/count fields, accumulating
 * every nested access/action. Failure preserves the exact deepest state.
 * A returned result requires actual maintenance, stack loads and RETAB.
 */
int vm_sptm_cpu_page_allocate(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *input, sptm_boot_allocate_result *result,
    sptm_boot_allocate_state *out);
/* Actual NVMe queue request: (kind=0x0A,pages=8,pool=2).
 * Executes the allocator's repeated8753C metadata/clear/permission loop.
 * All eight pages must complete their actual maintenance and return.
 * Partial failure exports the deepest current frame. No SIMD bank output.
 */
int vm_sptm_nvme_queue_pages_allocate(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *input, sptm_boot_allocate_result *result,
    sptm_boot_allocate_state *out);
#endif
