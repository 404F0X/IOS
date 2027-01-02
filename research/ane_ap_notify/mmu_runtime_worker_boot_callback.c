#include "mmu_runtime_worker_boot_callback.h"
#include <string.h>

int runtime_worker_boot_callback_reference(uint64_t entry,
    const uint64_t arguments[4],uint64_t return_pc,
    worker_boot_callback_result *out)
{
    memset(out,0,sizeof(*out));
    if(entry!=UINT64_C(0x8830)||!arguments){
        out->status=4;out->stop=entry;out->missing=entry;return 4;
    }
    /* 8830 CMP W2,#8 uses 32-bit subtraction and ARM NZCV. */
    uint32_t left=(uint32_t)arguments[2],right=8,difference=left-right;
    unsigned n=difference>>31,z=difference==0,c=left>=right;
    unsigned v=((left^right)&(left^difference))>>31;
    out->nzcv=(uint64_t)((n<<3)|(z<<2)|(c<<1)|v);
    out->value=arguments[0];
    if(z){
        out->status=4;out->stop=0x8840;out->missing=0x95a3c;return 4;
    }
    /* 8834 B.NE 8870; 8870 RET. No receiver dereference or other effect. */
    out->returned=1;out->stop=return_pc;
    return 0;
}
