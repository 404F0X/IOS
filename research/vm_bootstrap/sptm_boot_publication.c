/* Source writer order: m1n1 HV.load_macos_sptm:2252 then HV.start:2327-2330.
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Both existing producers run directly from raw caller bytes, with the same
 * publication callback. A later pending ADT does not roll back BootArgs. */
#include "sptm_boot_publication.h"
#include <string.h>
int vm_sptm_boot_publication_reference(const uint8_t *bootargs,size_t bootargs_size,
    const uint8_t *tree,size_t tree_size,const vm_sptm_adt_edit *edits,size_t edit_count,
    const vm_sptm_bootargs_layout *ba,const vm_sptm_adt_layout *dt,
    vm_sptm_boot_publication_write write,void *opaque,vm_sptm_boot_publication_result *r)
{
    if(!r)return VM_BOOT_PUBLICATION_BAD_ARGUMENT;
    memset(r,0,sizeof(*r));
    if(!ba||!dt){r->status=VM_BOOT_PUBLICATION_BAD_ARGUMENT;return r->status;}
    r->stage=1;
    if(vm_sptm_bootargs_source_reference(bootargs,bootargs_size,ba,write,opaque,&r->bootargs)){
        r->status=VM_BOOT_PUBLICATION_BOOTARGS_PENDING;return r->status;
    }
    r->bootargs_retired=1;r->stage=2;
    if(vm_sptm_adt_source_reference(tree,tree_size,edits,edit_count,dt,write,opaque,&r->adt)){
        r->status=VM_BOOT_PUBLICATION_ADT_PENDING;return r->status;
    }
    r->adt_retired=1;r->stage=3;r->status=VM_BOOT_PUBLICATION_COMPLETE;return r->status;
}
