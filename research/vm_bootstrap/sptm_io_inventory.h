#ifndef VM_SPTM_IO_INVENTORY_H
#define VM_SPTM_IO_INVENTORY_H

#include "sptm_boot_allocate.h"

typedef struct {
    service_table_call pending;
    mapper_word stop, missing, width, reads, writes, actions;
    mapper_word allocations, rows, q0_zeroed;
    mapper_word physical, virtual_address, last_metadata;
    unsigned status, returned;
} sptm_io_inventory_result;

/* Actual main74FB8..74FC0 ->89ED8..8A004. All values, RAM, roots and
 * architectural callbacks belong to the caller. No BootArgs fields or
 * global backing are declared by this component.
 *
 * Entry may be any implemented instruction PC below, or87334 with the live
 * LR produced by89F70/89F80/89FF4. Boundary is tested before each instruction;
 * zero means8A004 (before its STUR). A reached boundary has status0 and
 * returned0. Optional8A004 executes the actual STUR and stops at8A008, whose
 * remaining parser preparation is outside this component.
 *
 * Allocation entry87334 is also a boundary. The existing composed allocator
 * executes atomically with respect to this component's boundary parameter;
 * a requested interior allocator boundary stops at87334 with status4 and a
 * real pending call instead of executing past it. A nested dependency failure
 * exports the deepest live state/pending call without supplying a return.
 *
 * Main actions:17 PACIBSP89ED8 (operand=LR,*value=SP). Nested allocations use
 * all strict actions documented by sptm_cpu_page_allocate.h. Q0 is zero after
 * an actual completed allocation; Q1..Q31 retain caller ownership.
 *
 * Status1 read,2 write,3 action,4 unimplemented/deferred PC,5 unknown consumed
 * register/SP/NZCV. Missing indexes31/32 identify SP/NZCV. Callee-save STP
 * spills retain the input raw representation without promoting unknown GPRs;
 * all semantic/address consumption requires the corresponding known bit.
 */
int vm_sptm_io_inventory(const mapper_bus *bus, mapper_word base, mapper_word entry,
    const sptm_boot_allocate_state *input, mapper_word boundary,
    sptm_io_inventory_result *result, sptm_boot_allocate_state *out);

#endif
