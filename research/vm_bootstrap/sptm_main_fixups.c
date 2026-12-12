/* Genuine PAuth profile of the shared structured main chain dispatcher. */
#include "sptm_main_fixups.h"
int vm_sptm_main_fixups_reference(const mapper_bus *b,mapper_word entry,
    const mapper_word x[31],mapper_word sp,mapper_word nzcv,
    service_table_invoke_fn invoke,void *opaque,sptm_main_fixups_result *r) {
    return vm_sptm_main_entry_reference(b,entry,x,sp,nzcv,8,invoke,opaque,r);
}
