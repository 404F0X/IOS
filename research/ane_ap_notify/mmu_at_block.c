/* Independent AT S1E1R L1-table -> L2-block reference, classic EL1 NS.
 * ATAccess_Read.pan=FALSE: AP/PAN/PXN do not refuse this privileged read.
 * 0 PAR available, 1 missing input, 2 unsupported encoding/regime.
 */
#include <stdint.h>
#include <stddef.h>
struct cell {uint64_t address,value,available;};
static uint64_t fault(unsigned imp16,unsigned fsc)
{return ((uint64_t)imp16<<48)|UINT64_C(0x801)|((uint64_t)fsc<<1);}
int mmu_at_block_reference(const uint64_t *regs,unsigned present,uint64_t va,
    const struct cell *cells,size_t n,unsigned profile,unsigned ns,
    unsigned imp10,unsigned imp16,uint64_t *par)
{
    if(present!=15||!profile)return 1;
    if(ns>1||imp10>1||imp16>65535)return 2;
    uint64_t ctl=regs[0],tcr=regs[1],ttbr=regs[2];
    if(va>>40||!(ctl&1)||(ctl&(UINT64_C(1)<<25)))return 2;
    if((tcr&63)!=24||((tcr>>14)&3)!=2||((tcr>>32)&7)!=2)return 2;
    const unsigned excluded[]={7,37,39,40,41,59};
    for(unsigned i=0;i<6;i++)if(tcr&(UINT64_C(1)<<excluded[i]))return 2;
    if(ttbr&127)return 2;
    uint64_t table=ttbr&UINT64_C(0x0000ffffffffff80);
    if(table>>40){*par=fault(imp16,0);return 0;}
    uint64_t leaf=0,base=0;
    for(unsigned level=1;level<=2;level++){
        unsigned shift=level==1?36:25;
        uint64_t slot=table+8*((va>>shift)&(level==1?15:2047));
        size_t i=0;while(i<n&&cells[i].address!=slot)i++;
        if(i==n||cells[i].available!=255)return 1;
        uint64_t d=cells[i].value;
        if(!(d&1)){*par=fault(imp16,4+level);return 0;}
        if((level==1&&(d&3)!=3)||(level==2&&(d&3)!=1))return 2;
        if(d&0x3000||d&(UINT64_C(15)<<48))return 2;
        base=d&UINT64_C(0x0000ffffffffc000);
        if(base>>40){*par=fault(imp16,level);return 0;}
        if(level==1)table=base;
        else leaf=d;
    }
    if(base&((UINT64_C(1)<<25)-1)||leaf>>59)return 2;
    if(!(leaf&1024)){*par=fault(imp16,10);return 0;}
    unsigned sh=(unsigned)(leaf>>8)&3;
    unsigned attr=(unsigned)(regs[3]>>(8*((leaf>>2)&7)))&255;
    if(sh==1)return 2;
    unsigned device=attr==0||attr==4||attr==8||attr==12;
    if(!device&&(!(attr>>4)||!(attr&15)))return 2;
    if(!device&&!(ctl&4))attr=0x44;
    if(device||attr==0x44)sh=2;
    uint64_t pa=base|(va&UINT64_C(0x1ffffff));
    *par=((uint64_t)attr<<56)|(pa&UINT64_C(0x0000fffffffff000))|
         2048|((uint64_t)imp10<<10)|((uint64_t)ns<<9)|((uint64_t)sh<<7);
    return 0;
}
