/* Reuse the established independent algorithms with new same-reset inputs.
 * No old configuration/object/heap or successful PAR bytes are imported. */
#include "bootstrap_configuration.c"
#include "mmu_at.c"
#include "mmu_runtime_tlbi.c"

uint64_t mmu_configuration_page_size(unsigned shift){return UINT64_C(1)<<shift;}
uint64_t mmu_configuration_page_mask(unsigned shift){return(UINT64_C(1)<<shift)-1;}
void mmu_configuration_aidr(uint64_t aidr,unsigned char *component_page)
{
    unsigned char enabled=(aidr&UINT64_C(12))!=0;
    component_page[0x416]=enabled;
    component_page[0x4f6]=enabled;
}

/* 83c8 obtains the trailing memory interval;3b5a8 rounds it inward and
 * creates the kernel's0x2000000000 alias. The literal mapping policy is2/1.
 * Reuse the independent recursive mapper, including its real page inventory. */
int runtime_configuration_heap_map(U ttbr,U image_end,read_fn rd,read_fn phys,
                                  write_fn wr,lifecycle *out)
{
    memset(out,0,sizeof(*out));
    U page=rd(0xb4080,4),size=rd(0xb4084,4);
    if(page!=14||size!=(UINT64_C(1)<<page))return 40;
    U low=(image_end+size-1)&~(size-1),high=rd(0xd9cd0,8)&~(size-1);
    if(high<=low||rd(0xb0350,4)!=2||rd(0xb0354,4)!=1)return 41;
    U flags=UINT64_C(0x0100011b);
    U attrs=UINT64_C(0x60000000000641)|((flags<<31)&UINT64_C(0x780000000000000));
    U va=UINT64_C(0x2000000000)|low,context=0;
    for(unsigned j=0;j<2;j++){
        U candidate=0x50bf20+48*j,base=rd(candidate+16,8),span=rd(candidate+24,8);
        if((va>>page)>=base&&((va+high-low)>>page)<=base+span){context=candidate;break;}
    }
    if(!context)return 42;
    model m={rd,phys,wr,ttbr,0,14,11,UINT64_C(0x3ffffffc000),rd(0x50bf80,8),out};
    return range(&m,context,rd(context,8),rd(context+8,8),va,low,high-low,attrs);
}
