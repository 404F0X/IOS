#ifndef VM_SPTM_MAIN_ENTRY_H
#define VM_SPTM_MAIN_ENTRY_H
#include "macho_query.h"

enum { VM_SPTM_MAIN_PACIA = 16, VM_SPTM_MAIN_PACIBSP = 17 };
typedef struct {
    service_table_call pending;
    mapper_word x[31], sp, nzcv, pc;
    mapper_word value, stop, missing, width, reads, writes, actions;
    mapper_word format, chain_count, chain_index, nodes, fixed, authenticated;
    mapper_word slot, raw, target, modifier;
    unsigned status, returned;
} sptm_main_entry_result;

/* Main73638 prologue and complete format6/7 chain dispatcher. Stops before
 * 73670 when all chains finish. This is an internal boundary, not a return.
 * Profile7 declares an opaque return/PACIBSP function ABI; input SP loses D0,
 * X19..X30 are saved, X1 retains the incoming BootArgs pointer. No BootArgs
 * memory is needed before the dispatcher completes.
 *
 * Authenticated format7 nodes require action16 at73850: operand=target X17,
 * *result initially contains discriminator X16, success replaces *result
 * with the independently signed pointer. A missing architecture service
 * stops at the actual PACIA1716 word; inactive/unknown data PAC is never
 * silently accepted. Input keys/CPU state belong to the caller's domain.
 * Every Result GPR/SP/NZCV describes the stopped machine Frame.
 * Profile8 instead executes PACIBSP through action17 at73638: operand=LR,
 * *result initially SP, success replaces it with signed LR. Both profiles
 * require independent action16 semantics for authenticated data nodes.
 * The image base is entry-73638; PC/data addresses follow that actual loaded
 * copy. The original fixed linked address remains accepted unchanged.
 */
int vm_sptm_main_entry_reference(const mapper_bus *, mapper_word entry,
    const mapper_word registers[31], mapper_word sp, mapper_word nzcv,
    unsigned profile, service_table_invoke_fn, void *, sptm_main_entry_result *);
#endif
