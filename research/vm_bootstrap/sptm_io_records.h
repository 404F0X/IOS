#ifndef VM_SPTM_IO_RECORDS_H
#define VM_SPTM_IO_RECORDS_H

#include "sptm_entry_slot_cpu_map.h"

/* Exact normal8A234..8A3DC caller words, stopping BEFORE8A3E0.
 * Entries: base+8A234 (qsort returned), +8A27C (before BL8829C), or
 * +8A280 (after its real return). Input owns the actual enclosing89ED8
 * stack, caller LR, known bits, published globals and sorted24B IO rows.
 * Published [SP+38,+48) caller-save storage remains on that same Bus.
 * Non-SKIO rows require attribute bit14; others follow the actual skip.
 * SKIO rows publish kind54 and skip8829C; other selected rows publish
 * kind26, execute the shared strict8829C map body, then increment594C8.
 * These classifications are read from each actual row, never hardcoded.
 *
 * boundary=0 means base+8A3E0. Explicit boundary may be any aligned PC in
 * [8A234,8A3E0]; it is tested BEFORE that instruction. A boundary inside a
 * nested mapper is not admitted: the caller can stop at8A27C or8A280.
 * A successful boundary leaves status0 and its exact current CPU state.
 * The enclosing89ED8 has not returned, and8A3E0 is not executed.
 *
 * status1/2 read/write;3 architecture action;4 unsupported/diagnostic
 * target or invalid entry/boundary;5 consumed unknown GPR/SP/NZCV
 * (missing=register index,31=SP,32=NZCV). Branches to diagnostics retain
 * their actual target before the first unsupported instruction. An actual
 * BL records LR before entering its callee. Nested failures export their
 * own deepest state, stop, missing and width and every preceding write.
 *
 * Counts use sptm_entry_slot_cpu_map_result: all own+nested reads, writes,
 * attempted actions; entered reservations/commits; returned8829C mappings.
 * LDAPR and all nested atomics/maintenance require the caller's explicit
 * synchronous Normal-RAM software Bus. No hardware access is performed
 * except a caller-selected strict Bus callback. Existing actions17/18 and
 * allocator/table actions pass through with their established operands.
 * No SIMD operation occurs in these caller words; the existing nested
 * mapper/table contract retains ownership of its actual SIMD effects.
 *
 * Link: sptm_io_records.c, sptm_entry_slot_cpu_map.c, sptm_boot_tables.c,
 * and the existing transitive table/allocator dependencies of the mapper.
 */
int vm_sptm_io_records_reference(const mapper_bus *, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *, mapper_word boundary,
    sptm_entry_slot_cpu_map_result *, sptm_boot_allocate_state *);

#endif
