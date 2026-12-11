/* Independent readable selected caller and downstream runtime state.
 * Inputs are the saved selector/part and file patchbay bytes. No MIDR
 * classifier is called or reimplemented here. */
#include <stdint.h>
#include <string.h>
static uint64_t get64(const uint8_t *p) { uint64_t v;memcpy(&v,p,8);return v; }
static void put32(uint8_t *p,uint32_t v) { memcpy(p,&v,4); }
static void put64(uint8_t *p,uint64_t v) { memcpy(p,&v,8); }

int rtkit_cpu_caller(uint32_t selector,uint32_t part,uint32_t file_frequency,
    const uint8_t *before,uint8_t *after,uint64_t base,uint64_t size,
    uint64_t sp,uint64_t fp,uint64_t outputs[5])
{
    if(selector!=0x16 || part!=3 || sp<base+16 || fp<base+4 ||
        sp+32>base+size || fp>base+size)return -1;
    /* selector22 skips the implementation-defined register setup and joins
     * the common patchbay frequency copy/conditional MSR and epilogue. */
    memcpy(after,before,(size_t)size);
    /* Original memcpy helper's real frame saves remain after its return. */
    put64(after+(sp-base-16),fp);put64(after+(sp-base-8),UINT64_C(0x95330));
    put32(after+(fp-base-4),file_frequency);
    outputs[0]=UINT64_C(0x94a10);outputs[1]=sp+32;
    outputs[2]=get64(before+(sp-base+16));
    outputs[3]=get64(before+(sp-base+24));
    outputs[4]=file_frequency!=0; /* whether CNTFRQ_EL0 is actually written */
    return 0;
}

int rtkit_cpu_runtime_arguments(const uint8_t *before,uint8_t *after,
    uint64_t base,uint64_t size,uint64_t sp,uint64_t fp,const uint8_t flag[8],
    const uint8_t bss_parameter[8])
{
    if(sp<base+16 || sp+64>base+size)return -1;
    memcpy(after,before,(size_t)size);
    memcpy(after+(sp-base+56),flag,8);
    memcpy(after+(sp-base+48),bss_parameter,8);
    /* The second original memcpy call replaces the first helper's saves. */
    put64(after+(sp-base-16),fp);put64(after+(sp-base-8),UINT64_C(0x94a34));
    return 0;
}
void rtkit_cpu_runtime_BSS(uint64_t linked_start,uint64_t linked_end,
    uint64_t provided_length,uint64_t provided_start,uint64_t out[3])
{
    out[0]=provided_start?provided_length:linked_end-linked_start;
    out[1]=provided_start?provided_start:linked_start;
    out[2]=out[0]+out[1];
}

int rtkit_cpu_bss_prologue(const uint8_t *before,uint8_t *after,
    uint64_t base,uint64_t size,uint64_t sp,const uint64_t saved[4])
{
    if(sp<base+48 || sp>base+size)return -1;
    memcpy(after,before,(size_t)size);
    for(unsigned i=0;i<4;i++)put64(after+(sp-base-32)+8*i,saved[i]);
    /* The complete memset wrapper saves its own frame before tail-entering
     * the zero-fill loop. That loop's first external store is still absent. */
    put64(after+(sp-base-48),sp-16);
    put64(after+(sp-base-40),UINT64_C(0x95e8));
    return 0;
}
