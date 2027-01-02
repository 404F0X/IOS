#ifndef VM_SPTM_BOOT_PUBLICATION_H
#define VM_SPTM_BOOT_PUBLICATION_H
#include "sptm_bootargs_source.h"
#include "sptm_adt_source.h"
/* Writer-order component, raw caller ABI. The caller explicitly declares
 * coherent DT layouts/capacity; native runtime loader inputs are not inferred. */
typedef vm_sptm_bootargs_write vm_sptm_boot_publication_write;
typedef struct {
    vm_sptm_bootargs_result bootargs;
    vm_sptm_adt_result adt;
    uint32_t status,stage,bootargs_retired,adt_retired;
} vm_sptm_boot_publication_result;
enum {VM_BOOT_PUBLICATION_COMPLETE=0,VM_BOOT_PUBLICATION_BOOTARGS_PENDING=1,
      VM_BOOT_PUBLICATION_ADT_PENDING=2,VM_BOOT_PUBLICATION_BAD_ARGUMENT=3};
int vm_sptm_boot_publication_reference(const uint8_t *bootargs,size_t bootargs_size,
    const uint8_t *tree,size_t tree_size,const vm_sptm_adt_edit *edits,size_t edit_count,
    const vm_sptm_bootargs_layout *,const vm_sptm_adt_layout *,
    vm_sptm_boot_publication_write,void *,vm_sptm_boot_publication_result *);
#endif
