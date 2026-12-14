#ifndef VM_SPTM_IO_OWNER_PUBLISH_H
#define VM_SPTM_IO_OWNER_PUBLISH_H

#include "sptm_entry_slot_cpu_map.h"

/* T8132 ordinary owner allocation suffix, after the real 87334 return.
 * Initial entry is base+8D6CC. The actual 8D674 frame remains on the Bus:
 * [SP+10] X22/X21, [SP+20] X20/X19, [SP+30] FP/signed LR.
 * X0 is the allocated physical address, X19 the page count, X21 the
 * one-based owner, and X20 the phase address. No allocation is emulated.
 * The suffix writes the byte owner metadata, translates through the actual
 * A5A58/A5A60 range table (phase bit8) or the existing direct-map globals,
 * and RETABs using action18 before running 8E54C..8E568.
 *
 * entry/boundary may also name any implemented instruction in this suffix
 * or the caller continuation. boundary=0 means base+8E56C, BEFORE BLRAA.
 * The callback pointer X8 is retained with its original signature. The
 * callback, failed range lookup (8D774) and disabled owner (8E624) are
 * strict unimplemented boundaries. No callback or device access occurs.
 *
 * Counts/status use sptm_entry_slot_cpu_map_result: status0=boundary;
 * 1/2=read/write failure;3=action failure (missing=word);4=unimplemented
 * target/invalid entry or boundary;5=consumed unknown GPR, SP31 or NZCV32.
 * Successful Bus RAM reads define their destination, including actual
 * saved stack slots. The caller supplies their upstream RAM provenance.
 * LDAPR requires the caller's explicit synchronous Normal-RAM Bus.
 * Action18 receives signed LR as operand and SP as initial *value, and
 * returns the actual authenticated PC. LR is not replaced by that PC.
 * No SIMD instructions occur. Link only sptm_io_owner_publish.c.
 */
int vm_sptm_io_owner_publish_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word boundary,
    sptm_entry_slot_cpu_map_result *, sptm_boot_allocate_state *);

/* Resume the actual8D674 frame at8D6CC after allocation. The known-bit
 * mask comes from that caller's own8D674 entry; register values are read
 * from its live stack. caller_return must match the real RETAB target.
 * Marks every allocated page with its owner and resolves the resulting VA.
 */
int vm_sptm_io_owner_pages_return_reference(const mapper_bus *, mapper_word base,
    const sptm_boot_allocate_state *input, mapper_word caller_return,
    mapper_word saved_known_mask, sptm_entry_slot_cpu_map_result *result,
    sptm_boot_allocate_state *out);
#endif
