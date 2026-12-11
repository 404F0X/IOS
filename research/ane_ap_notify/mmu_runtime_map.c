/* Independent range/context/table algorithm, bounded to the new retained input.
 * Reads originate in initial RAM, not recorded target writes. Stack effects and
 * complete CPU state are independently covered by original-word Unicorn. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef U (*read_fn)(U,unsigned);
typedef struct {
    U context,attrs,slot,before,after,block,va,pa,length,tlbi;
    U lock_before,lock_after,writes;
} result;

int runtime_map_first_block(const U *arguments,U daif,read_fn rd,result *r)
{
    memset(r,0,sizeof(*r));
    unsigned page=(unsigned)rd(0xb4080,4),stride=(unsigned)rd(0xb4088,4);
    U pagebytes=rd(0xb4084,4);
    if(page!=14||stride!=11||pagebytes!=(UINT64_C(1)<<page))return 1;
    r->lock_before=rd(0x50a548,4);
    if(r->lock_before||!(daif&0x80))return 2;
    r->lock_after=1;
    U query=arguments[1],pages=arguments[2];
    const U candidates[]={0x50bf20,0x50bf50};
    for(unsigned i=0;i<2;i++){
        U start=rd(candidates[i]+16,8),size=rd(candidates[i]+24,8);
        if(query>=start&&query+pages>=query&&query+pages<=start+size){r->context=candidates[i];break;}
    }
    if(!r->context)return 3;
    /* This input's complete9638c branches: cache/type200 ->405,
     * low permission1b ->60000000000040, no other flags. */
    if(arguments[3]!=0x21b)return 4;
    r->attrs=UINT64_C(0x60000000000445);
    r->va=query<<page;r->pa=arguments[0]<<page;r->length=pages<<page;
    U table=rd(r->context,8),shift=rd(r->context+8,8);
    U origin=rd(r->context+16,8)<<page,delta=rd(0x50bf80,8);
    U addressmask=((UINT64_C(1)<<42)-1)&~(pagebytes-1);
    for(unsigned depth=0;depth<3;depth++){
        if(shift<page||shift>=63)return 5;
        U index=((r->va-origin)>>shift)&((UINT64_C(1)<<stride)-1);
        r->slot=table+8*index;r->before=rd(r->slot,8);
        if(shift>page&&(r->before&2)){
            table=(r->before&addressmask)-delta;shift-=stride;continue;
        }
        r->block=UINT64_C(1)<<shift;
        if(r->va&(r->block-1)||r->pa&(r->block-1)||r->length<r->block)return 6;
        r->after=(r->pa&addressmask)|r->attrs|(shift==page?2:0);
        r->tlbi=r->va>>12;r->writes=2;
        return 0;
    }
    return 7;
}
