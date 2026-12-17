#ifndef VM_MONITOR_CALLER_H
#define VM_MONITOR_CALLER_H
#include "monitor_image_args.h"
/* Explicit ordinary-data ABI at75E3C: X8 is this actor's already-published
 * CPU record; SP and saved GPRs retain this actor's current component frame.
 * The caller supplies the record from its retained TPIDR_EL2 publication.
 * This is not a claim about the unexecuted75E18/75E20 system-register reads.
 * Executes the real75E48 X19 initializer and stops at76024. */
int vm_monitor_caller(const mapper_bus *, mapper_word base,
                      const sptm_boot_allocate_state *,
                      monitor_image_args_result *, sptm_boot_allocate_state *);
#endif
