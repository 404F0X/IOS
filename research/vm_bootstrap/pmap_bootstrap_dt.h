#ifndef VM_PMAP_BOOTSTRAP_DT_H
#define VM_PMAP_BOOTSTRAP_DT_H
#include "pmap_bootstrap_kernel.h"
/* origin0 means known. A nonzero origin is an opaque complete64-bit value,
 * not a guessed integer. Initial unknown GPRj uses origin j+1. Typed stack
 * saves/restores preserve this identity; arithmetic requires known input. */
typedef int (*pmap_dt_read_fn)(void *, mapper_word pc, mapper_word address, unsigned bytes,
                               mapper_word *value, mapper_word *origin);
typedef int (*pmap_dt_write_fn)(void *, mapper_word pc, mapper_word address, unsigned bytes,
                                mapper_word value, mapper_word origin);
typedef struct {
    void *opaque;
    pmap_dt_read_fn read;
    pmap_dt_write_fn write;
    mapper_action_fn action;
} pmap_bootstrap_dt_bus;
typedef struct {
    pmap_steal_mapping_state cpu;
    mapper_word q_known_mask, origin[31];
} pmap_bootstrap_dt_state;
typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word lookup_value, lookup_returns, property_returns, skip_returns, retab_returns,
        plain_returns, io_ranges, io_count;
    unsigned status, returned;
} pmap_bootstrap_dt_result;
/* Actual8700A50 caller continuation, active SecureDT helpers and PV caller.
 * Lookup handles path components and recursive sibling-subtree skipping;
 * absent queries work for NULL and nonempty nodes. skip_returns counts
 * both property-only and recursive subtree helper returns. IO getter is
 * real; the following8726C8C translation remains pending. No successful
 * service or host query result supplies a node/property. */
int vm_pmap_bootstrap_dt_reference(const pmap_bootstrap_dt_bus *, mapper_word entry,
                                   const pmap_bootstrap_dt_state *, pmap_bootstrap_dt_result *,
                                   pmap_bootstrap_dt_state *);
/* A single active SecureDT lookup or property call from another consumer.
 * Return at its own authenticated LR with all typed registers preserved. */
int vm_pmap_bootstrap_dt_service(const pmap_bootstrap_dt_bus *, mapper_word entry,
                                 const pmap_bootstrap_dt_state *, pmap_bootstrap_dt_result *,
                                 pmap_bootstrap_dt_state *);
#endif
