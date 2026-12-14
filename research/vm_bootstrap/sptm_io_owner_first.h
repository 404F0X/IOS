#ifndef VM_SPTM_IO_OWNER_FIRST_H
#define VM_SPTM_IO_OWNER_FIRST_H

#include "sptm_entry_slot_cpu_map.h"

/* Fixed T8132 first SART descriptor callback, with the caller's live frame.
 * Entry is base+8E56C, before its real BLRAA X8,X17. Boundary is checked
 * before every instruction; zero means base+7A604, before BL722F4.
 * Executes 7A5A8 ->8D7E0(register) ->8DD0C(get) ->7A604, retaining the
 * outer 7A5A8 frame and signed LR. All addresses are relative to base.
 *
 * Actions:23 BLRAA (operand=X8,*value initially X17, output=actual target,
 * which must equal base+7A5A8);17 PACIBSP and18 RETAB (operand=LR,
 * *value initially SP, output=signed LR/authenticated return target);
 * 12 MRS (operand=raw word,*value initially0, output=register value).
 * MRS D53EF808/D53EFB28 read the live GXF guard/context; the genuine
 * guard-zero alternative reads TPIDR_EL2 with D53CD048. No source is made up.
 * LDAPR uses the synchronous single-PE Normal-RAM read callback.
 *
 * Status0=boundary;1/2=read/write;3=action rejected(missing=raw word);
 * 4=uncovered actual PC/invalid entry;5=unknown consumed register
 * (missing=register number,31=SP,32=NZCV). Raw save/restore pairs preserve
 * the input known bits through this invocation. Partial stopped frames are
 * outputs, not additional entry ABIs. Other counters follow cpu_map_result;
 * reservations/commits/mappings stay0, since no allocator/table is called.
 */
int vm_sptm_io_owner_first_reference(const mapper_bus *bus, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *input, mapper_word boundary,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out);

/* Live register/get entries 8D7E0 and 8DD0C on the current caller's Bus.
 * The known input X30 is the real BL return boundary. PACIBSP/RETAB,
 * stack spills, owner lookup and record bytes use the same code above.
 * Each entry stops only after its own authenticated return reaches X30.
 */
int vm_sptm_io_owner_record_state_reference(const mapper_bus *bus, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *input,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out);

#endif
