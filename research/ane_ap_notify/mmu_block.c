/* Independent readable classic EL1 NS stage-1 reference.
 * Arm S1DirectBasePermissions/S1CheckPermissions; 16KiB, input40/output40.
 * 0 success; 1 missing; 2 unsupported; 3 architectural fault (out[7]=FSC).
 * r={SCTLR,TCR,TTBR0,MAIR,PAN}; present bits correspond to r[].
 * out={pa,va_base,pa_base,size,level,descriptor_address,descriptor,FSC}.
 */
#include <stdint.h>
#include <stddef.h>
struct cell { uint64_t address,value,available; };
static int fault(uint64_t *out,unsigned level,unsigned category)
{ out[7]=category+level; return 3; }
int mmu_block_reference(const uint64_t *r,unsigned present,unsigned profile,
    uint64_t va,unsigned access,const struct cell *cells,size_t n,uint64_t *out)
{
    if(!profile||(present&15)!=15)return 1;
    uint64_t ctl=r[0],tcr=r[1],root=r[2];
    if(access>2||va>>40||!(ctl&1)||ctl&((UINT64_C(1)<<25)|(UINT64_C(1)<<57)))return 2;
    if((tcr&63)!=24||((tcr>>14)&3)!=2||((tcr>>32)&7)!=2)return 2;
    const unsigned excluded[]={7,37,39,40,41,59};
    for(unsigned i=0;i<6;i++)if(tcr&(UINT64_C(1)<<excluded[i]))return 2;
    if(root&127)return 2;
    root&=UINT64_C(0x0000ffffffffff80);
    if(root>>40)return fault(out,0,0);
    unsigned table_ap=0,table_pxn=0;
    const unsigned shifts[]={36,25,14};
    for(unsigned i=0;i<3;i++){
        unsigned level=i+1;
        uint64_t slot=root+8*((va>>shifts[i])&(i?2047:15));
        size_t k=0;
        while(k<n&&cells[k].address!=slot)k++;
        if(k==n||cells[k].available!=255)return 1;
        uint64_t d=cells[k].value;
        if(!(d&1)||(i==2&&(d&3)!=3))return fault(out,level,4);
        if(d&(UINT64_C(15)<<48)||d&0x3000)return 2;
        root=d&UINT64_C(0x0000ffffffffc000);
        if(root>>40)return fault(out,level,0);
        if(i<2&&(d&3)==3){
            table_ap|=(unsigned)(d>>61)&3;
            table_pxn|=(unsigned)(d>>59)&1;
            continue;
        }
        if(!i||(i==1&&(root&((UINT64_C(1)<<25)-1)))||d>>59)return 2;
        if(!(d&1024))return fault(out,level,8);
        if(((d>>8)&3)==1)return 2;
        unsigned a=(unsigned)(r[3]>>(8*((d>>2)&7)))&255;
        unsigned device=a==0||a==4||a==8||a==12;
        if(!device&&(!(a>>4)||!(a&15)))return 2;
        unsigned ap=(unsigned)(d>>6)&3;
        unsigned user=(ap&1)&&!(table_ap&1);
        unsigned write=!(ap&2)&&!(table_ap&2),ok;
        if(access==2){
            ok=!((d&(UINT64_C(1)<<53))||table_pxn||
                 (user&&write)||((ctl&(UINT64_C(1)<<19))&&write));
            if(device&&ok)return 2;
        }else{
            ok=access==0||write;
            if(user){
                if(!(present&16))return 1;
                if(r[4]>1)return 2;
                if(r[4])ok=0;
            }
        }
        if(!ok)return fault(out,level,12);
        uint64_t size=UINT64_C(1)<<shifts[i];
        out[0]=root|(va&(size-1));out[1]=va&~(size-1);out[2]=root;
        out[3]=size;out[4]=level;out[5]=slot;out[6]=d;
        return 0;
    }
    return 2;
}
