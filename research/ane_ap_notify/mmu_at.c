/* Independent C oracle for the explicitly bounded classic three-level regime.
 * Status0=architectural PAR,1=missing input,2=unsupported regime/encoding. */
#include <stdint.h>
#include <stddef.h>
struct cell {uint64_t address,value,available;};
static uint64_t fault(uint64_t policy,unsigned fsc)
{return(policy<<48)|UINT64_C(0x801)|((uint64_t)fsc<<1);}
int mmu_at_reference(const uint64_t *r,unsigned present,uint64_t va,
    const struct cell *cells,size_t count,unsigned profile,unsigned ns,
    unsigned imp10,unsigned imp16,uint64_t *par)
{
    if(present!=15||!profile)return 1;
    if(ns>1||imp10>1||imp16>65535)return 2;
    uint64_t ctl=r[0],tcr=r[1],table=r[2]&UINT64_C(0x0000ffffffffff80);
    if(va>=UINT64_C(0x10000000000)||!(ctl&1)||(ctl&(UINT64_C(1)<<25)))return 2;
    if((tcr&63)!=24||((tcr>>14)&3)!=2||((tcr>>32)&7)!=2)return 2;
    const unsigned disabled[]={7,37,39,40,41,59};
    for(unsigned i=0;i<sizeof(disabled)/sizeof(*disabled);++i)if(tcr&(UINT64_C(1)<<disabled[i]))return 2;
    if(r[2]&127)return 2;
    if(table>>40){*par=fault(imp16,0);return 0;}
    const unsigned shifts[]={36,25,14};
    for(unsigned i=0;i<3;++i){
        const unsigned level=i+1;
        uint64_t slot=table+8*((va>>shifts[i])&(i?2047:15)),desc=0;
        size_t j;
        for(j=0;j<count;++j)if(cells[j].address==slot)break;
        if(j==count||cells[j].available!=255)return 1;
        desc=cells[j].value;
        if(!(desc&1)){*par=fault(imp16,4+level);return 0;}
        if((desc&3)!=3){if(level!=3)return 2;*par=fault(imp16,7);return 0;}
        if(desc&0x3000)return 2;
        if(desc&(UINT64_C(15)<<48))return 2;
        table=desc&UINT64_C(0x0000ffffffffc000);
        if(table>>40){*par=fault(imp16,level);return 0;}
        if(level<3)continue;
        if(desc>>59)return 2;
        if(!(desc&1024)){*par=fault(imp16,11);return 0;}
        unsigned sh=(desc>>8)&3,attr=(r[3]>>(8*((desc>>2)&7)))&255;
        if(sh==1)return 2;
        int device=attr==0||attr==4||attr==8||attr==12;
        if(!device&&(!(attr>>4)||!(attr&15)))return 2;
        if(!device&&!(ctl&4))attr=0x44;
        if(device||attr==0x44)sh=2;
        *par=((uint64_t)attr<<56)|((table|(va&16383))&UINT64_C(0x0000fffffffff000))|
            2048|((uint64_t)imp10<<10)|((uint64_t)ns<<9)|((uint64_t)sh<<7);
        return 0;
    }
    return 2;
}

uint64_t mmu_at_target_consumer(uint64_t par)
{return(par&1)?UINT64_MAX:par&UINT64_C(0x3fffffffff000);}
