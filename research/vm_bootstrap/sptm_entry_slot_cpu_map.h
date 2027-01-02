#ifndef VM_SPTM_ENTRY_SLOT_CPU_MAP_H
#define VM_SPTM_ENTRY_SLOT_CPU_MAP_H
#include "sptm_boot_allocate.h"
typedef struct {
    mapper_word stop, missing, width, reads, writes, actions, reservations, commits, mappings;
    unsigned status;
} sptm_entry_slot_cpu_map_result;
/* Actual730A4/730B8/730CC BL8829C, then actual CPU record stores and
 * 730D4..730F8 return to896B8. 89D5C and its caller are outside this scope.
 * Same mapped Bus, active-PAuth profile8 throughout. Actions17/18 sign and
 * authenticate the actual LR with *value initially current SP; nested table
 * actions (including11 DMB/ISB and allocator actions) pass through unchanged.
 * LDAPR/LDADDH and STLRB use the caller's explicitly synchronous single-PE
 * Normal-RAM Bus semantics. STLRB730D8 emits its actual one-byte write;
 * no architecture completion or hardware state is synthesized here.
 * status0=returned896B8; 1/2=read/write; 3=action (missing=word);
 * 4=actual nested dependency/other BL or invalid entry; 5=unknown register
 * (missing=index,31=SP). Failed nested calls export their own partial state
 * and exact stop/missing/width, retaining every preceding write and action.
 * reservations/commits count entered calls; mappings counts returned8829C.
 */
int vm_sptm_entry_slot_cpu_map_reference(const mapper_bus *, mapper_word base, mapper_word entry,
                                         const sptm_boot_allocate_state *,
                                         sptm_entry_slot_cpu_map_result *,
                                         sptm_boot_allocate_state *);
/* Reuse the exact8829C body for the ordinary IO-record caller at8A27C.
 * caller must be base+8A27C, before its real BL. The helper produces LR,
 * executes its existing strict nested services, and returns at caller+4.
 * Result counters/status and state have the same meaning as above. This
 * entry does not execute the later CPU-specific730A8 stores/return suffix.
 */
int vm_sptm_entry_slot_cpu_map_call_reference(const mapper_bus *, mapper_word base,
    mapper_word caller, const sptm_boot_allocate_state *,
    sptm_entry_slot_cpu_map_result *, sptm_boot_allocate_state *);
#endif
