#ifndef VM_SPTM_BOOT_ENTRY_CALLER_H
#define VM_SPTM_BOOT_ENTRY_CALLER_H
#include "sptm_io_ranges.h"
/* Continue own actual750DC producer state. Reuses the checked8ED24 body
 * on this Bus; no enclosing caller register or completed table is supplied.
 * Kind21=PACIZA X16,24=XPACI X1;17/18 and12 match the existing dispatcher.
 * Kind11 at75120 records single-PE LDSETL ordering after its real read/write.
 */
int vm_sptm_boot_entry_caller_reference(const mapper_bus *,mapper_word base,
 const sptm_boot_allocate_state *,sptm_io_ranges_result *,sptm_boot_allocate_state *);
#endif
