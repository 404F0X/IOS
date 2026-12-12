#ifndef VM_SPTM_ENTRY_TABLES_H
#define VM_SPTM_ENTRY_TABLES_H
#include "macho_query.h"

typedef struct {
    mapper_word stop, missing, width, reads, writes;
    mapper_word virt_base, phys_base, mem_size;
    mapper_word root0, root1, alignment_delta, identity_base, exit_nzcv;
    unsigned status;
} sptm_entry_tables_result;

/* image_load_base is the physical address of linked S+4000, not S.
 * The three scalar arguments are the entry's BootArgs register inputs.
 * Success stops before the relocated S+6B374 DSB; no CPU action is supplied.
 */
int vm_sptm_entry_tables_reference(const mapper_bus *,
    mapper_word image_load_base, mapper_word virt_base, mapper_word phys_base,
    mapper_word mem_size, sptm_entry_tables_result *);
#endif
