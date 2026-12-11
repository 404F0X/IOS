#include "mmu_runtime_callbacks.h"
#include <string.h>

static int stop(ane_callback_result *r, uint32_t kind, uint64_t pc, uint64_t a)
{
    r->stop_kind=kind;r->stop_pc=pc;r->stop_address=a;return -1;
}
static int read64(const ane_callback_bus *b, ane_callback_result *r,
                  uint64_t pc, uint64_t a, uint64_t *value)
{
    unsigned char bytes[8];
    if(!b->read || !b->read(b->context,pc,a,8,bytes))return stop(r,1,pc,a);
    *value=0;
    for(unsigned i=0;i<8;++i)*value|=(uint64_t)bytes[i]<<(8*i);
    return 0;
}
static int write_values(const ane_callback_bus *b, ane_callback_result *r,
                        uint64_t pc, uint64_t a, uint64_t low,
                        uint64_t high, size_t width)
{
    unsigned char bytes[16];
    for(unsigned i=0;i<8;++i){
        bytes[i]=(unsigned char)(low>>(8*i));
        bytes[i+8]=(unsigned char)(high>>(8*i));
    }
    if(!b->write || !b->write(b->context,pc,a,width,bytes))return stop(r,2,pc,a);
    return 0;
}
static int invoke(const ane_callback_bus *b, ane_callback_result *r,
                   uint64_t pc, uint64_t target, uint64_t x0, uint64_t *result)
{
    if(!b->invoke || !b->invoke(b->context,pc,target,x0,result))return stop(r,3,pc,target);
    return 0;
}
int ane_callback_register_resume955f4(const ane_callback_bus *b, uint64_t callback,
                                    uint64_t table, uint32_t index,
                                    ane_callback_result *r)
{
    uint64_t cursor,next;
    memset(r,0,sizeof(*r));
    if(read64(b,r,0x955f4,table+8*(uint64_t)index,&r->head_slot))return -1;
    if(invoke(b,r,0x955fc,0xa575c,callback,&r->node))return -1;
    if(!r->node){
        if(invoke(b,r,0x95648,0xa51f4,0,&r->x0))return -1;
        r->completed=1;return 0;
    }
    if(write_values(b,r,0x95610,r->node,callback,0,16))return -1;
    if(invoke(b,r,0x95614,0x9baa8,0x50a540,NULL))return -1;
    cursor=r->head_slot;
    if(read64(b,r,0x95618,cursor,&next))return -1;
    while(next){
        ++r->existing_nodes;
        cursor=next+8;
        if(read64(b,r,0x95624,cursor,&next))return -1;
    }
    if(write_values(b,r,0x9562c,cursor,r->node,0,8))return -1;
    if(invoke(b,r,0x95638,0x9b964,0x50a540,NULL))return -1;
    r->x0=0;r->completed=1;return 0;
}
int ane_callback_register(const ane_callback_bus *b, uint64_t callback,
                          uint32_t event_class, ane_callback_result *r)
{
    uint32_t index=event_class-1;
    if(index>11 || !((UINT32_C(0xe0d)>>index)&1)){
        memset(r,0,sizeof(*r));r->x0=UINT32_C(0x80000001);r->completed=1;return 0;
    }
    return ane_callback_register_resume955f4(b,callback,0xd8820,index,r);
}
