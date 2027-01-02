#ifndef VM_SPTM_MAIN_FIXUPS_H
#define VM_SPTM_MAIN_FIXUPS_H
#include "sptm_main_entry.h"
typedef sptm_main_entry_result sptm_main_fixups_result;
/* Complete position-independent main chain dispatcher73638..73670.
 * Architecture action16 PACIA and17 PACIBSP execute original instructions
 * against the caller's own produced key bank. No key bank is passed here.
 * The image's actual base is entry-73638. The serialized Bus must translate
 * virtual data access through its own produced roots. Status0 denotes the
 * internal73670 boundary, before phase/BootArgs/DT publication.
 */
int vm_sptm_main_fixups_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,mapper_word nzcv,
    service_table_invoke_fn,void *,sptm_main_fixups_result *);
#endif
