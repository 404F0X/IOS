#ifndef VM_SPTM_REGISTER_CPU_ENTRY_H
#define VM_SPTM_REGISTER_CPU_ENTRY_H

#include "pmap_bootstrap_dt.h"

typedef struct {
    mapper_word stop, missing, width, reads, writes, actions, request, physical;
    unsigned status, request_ready;
} sptm_register_cpu_entry_result;

/* Entry 815B890 issues register-CPU request 14. Entry A8C8CC4 consumes
 * the producer's existing X16 selector and X0 physical ID.
 * Actions 17/18 sign/authenticate LR, 8 reads TPIDR_EL1 and 29 reads
 * GXF_STATUS_EL1. Failed reads preserve their exact instruction boundary.
 * request_ready stops before GENTER; no response or post-hook is supplied.
 * Opaque caller registers and spills retain their existing typed origins. */
int vm_sptm_register_cpu_entry_reference(
    const pmap_bootstrap_dt_bus *, mapper_word entry,
    const pmap_bootstrap_dt_state *, sptm_register_cpu_entry_result *,
    pmap_bootstrap_dt_state *);

#endif
