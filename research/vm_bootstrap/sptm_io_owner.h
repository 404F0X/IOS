#ifndef VM_SPTM_IO_OWNER_H
#define VM_SPTM_IO_OWNER_H

#include "sptm_entry_slot_cpu_map.h"

/* Ordinary first I/O-owner registration:
 *   8A3E0 -> BL8A3F4 ->8E4C0 -> BL8E548 ->8D674 -> BL8D6C8 ->87334.
 * Entry8E520 resumes the exact first MRS frame, including its existing signed
 * LR, private SP, descriptor/owner pointers and caller known mask.
 * Entry8E4C0 accepts the actual BL-produced caller state before the prologue
 * for subsequent descriptors. It consumes the supplied owner ID and table.
 * Entry8D674 accepts the actual allocation-setup BL frame and forwards its
 * live page-count argument to87334 without executing that allocator.
 * Boundary8E520 or87334 is checked before the instruction, status0. Zero
 * boundary means87334. No allocator return or missing input is supplied.
 * Other branches stop at their actual target with status4.
 *
 * Actions:17 PACIBSP (operand=LR,*out initially SP; output=signed LR);
 * 12 MRS (operand=raw 32-bit instruction,*out initially0; output=read value).
 * MRS PCs8E520/8D6A0 use D53EF808 (S3_6_C15_C8_0);8E528/8D6A8
 * use D53EFB28 (S3_6_C15_C11_1). Both sources are strictly caller-owned.
 *
 * State/result layouts are the existing allocator/map layouts. reads/writes
 * count successful ordered accesses; actions counts attempted callbacks.
 * reservations/commits/mappings stay0 because no table calls are entered.
 * Raw callee-save spills preserve the input representation and unknown bits;
 * semantic/address consumption requires known inputs. Status5 missing index
 * 31=SP,32=NZCV. All output registers, flags and SP reflect the stopped PC.
 */
int vm_sptm_io_owner_reference(const mapper_bus *bus, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *input, mapper_word boundary,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out);

#endif
