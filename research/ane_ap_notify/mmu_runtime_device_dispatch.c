#include "mmu_runtime_device_dispatch.h"
#include <string.h>

typedef struct {
    device_read_fn read;device_write_fn write;device_dispatch_invoke_fn invoke;
    void *opaque;device_dispatch_result *out;
} Dispatch;
static int load(Dispatch *d,device_word pc,device_word address,unsigned width,device_word *value)
{
    d->out->stop=pc;
    if(!d->read(d->opaque,pc,address,width,value)){
        d->out->status=DEVICE_MISSING_READ;d->out->missing=address;d->out->missing_size=width;return 0;
    }
    if(width==1)*value&=255;
    else if(width==4)*value&=UINT32_MAX;
    ++d->out->reads;return 1;
}
static int store(Dispatch *d,device_word pc,device_word address,unsigned width,device_word value)
{
    d->out->stop=pc;
    if(width==1)value&=255;
    else if(width==4)value&=UINT32_MAX;
    if(!d->write(d->opaque,pc,address,width,value)){
        d->out->status=DEVICE_MISSING_WRITE;d->out->missing=address;d->out->missing_size=width;return 0;
    }
    ++d->out->writes;return 1;
}
static int base_initialize(Dispatch *d,device_word object,const device_word args[31])
{
    device_word flag,base,length;
    if(!load(d,0x96bb4,object+0x18,1,&flag))return 0;
    if(!(flag&1)){
        if(!load(d,0x96bc0,object+8,8,&base))return 0;
        if(base){
            if(!load(d,0x96bc8,object+0x10,8,&length))return 0;
            device_word call[4]={base,length?length:1,args[2],args[3]},mapped;
            d->out->stop=0x9cd18;++d->out->invokes;
            if(!d->invoke || !d->invoke(d->opaque,0x96bd4,0x9cd18,call,&mapped)){
                d->out->status=5;d->out->missing=0x9cd18;return 0;
            }
            if(!mapped){
                /* Exact A51F4 MOV W0,5; MOVK W0,8000,LSL16; RET. */
                d->out->value=UINT32_C(0x80000005);return 1;
            }
            if(!load(d,0x96bdc,object+0x18,1,&flag))return 0;
            if(!store(d,0x96be0,object+8,8,mapped))return 0;
        }
    }
    d->out->value=0;
    return store(d,0x96bec,object+0x18,1,flag|1);
}
typedef struct {Dispatch *dispatch;device_word witness;} Leaf;
static int leaf_read(void *opaque,device_word pc,device_word address,unsigned width,device_word *value)
{
    Leaf *leaf=opaque;
    /* The reused leaf checks its saved W9 source. That actual 99E64 load has
     * already been executed once by this dispatcher, so reuse that receipt
     * solely for the leaf's provenance witness, not for a Device read. */
    if(pc==0x99e64){*value=leaf->witness;return 1;}
    return load(leaf->dispatch,pc,address,width,value);
}
static int leaf_write(void *opaque,device_word pc,device_word address,unsigned width,device_word value)
{ return store(((Leaf *)opaque)->dispatch,pc,address,width,value); }
static int apply(Dispatch *d,device_word object,const device_word initial[31])
{
    device_word r[31];memcpy(r,initial,sizeof(r));r[0]=object;r[30]=0x99db8;
    if(!load(d,0x99e60,object+8,8,&r[8]))return 0;
    if(!load(d,0x99e64,object+0x20,4,&r[9]))return 0;
    Leaf leaf={d,r[9]};device_result result;
    int status=runtime_device_reference(r,leaf_read,leaf_write,&leaf,&result);
    if(status){
        d->out->status=result.status;d->out->stop=result.stop;
        d->out->missing=result.missing;d->out->missing_size=result.missing_size;return 0;
    }
    d->out->value=0;return 1;
}
static int read_control(Dispatch *d,device_word object,device_word *base,device_word *value)
{
    return load(d,0xa569c,object+8,8,base)&&load(d,0xa56a4,*base+0x40,4,value);
}

int runtime_device_dispatch_reference(const device_word registers[31],
    device_read_fn read,device_write_fn write,device_dispatch_invoke_fn invoke,
    void *opaque,device_dispatch_result *result)
{
    if(!result)return DEVICE_INVALID_ARGUMENT;
    memset(result,0,sizeof(*result));result->stop=0x99d70;
    if(!registers||!read||!write){result->status=DEVICE_INVALID_ARGUMENT;return result->status;}
    Dispatch d={read,write,invoke,opaque,result};
    device_word object=registers[0],arg2=registers[2],arg3=registers[3],entry,base,value;
    uint32_t index=(uint32_t)registers[1]-1;
    if(index>22){result->value=UINT32_C(0x80000003);goto returned;}
    if(!load(&d,0x99d94,UINT64_C(0xb4256)+index,1,&entry))goto stopped;
    entry=UINT64_C(0x99da8)+4*entry;
    switch(entry){
    case 0x99da8: /* command1: base initializer, then apply only on success */
        if(!base_initialize(&d,object,registers))goto stopped;
        if((uint32_t)result->value)goto returned;
        /* fall through */
    case 0x99db0: /* command5 */
        if(!apply(&d,object,registers))goto stopped;
        break;
    case 0x99dc0: /* command4: hardware -> current object fields */
        if(!load(&d,0x99dc0,object+8,8,&base)||!load(&d,0x99dc8,base+0x40,4,&value))goto stopped;
        if(!store(&d,0x99dd0,object+0x24,1,value&1)||
           !store(&d,0x99ddc,object+0x20,4,(value>>8)&255)||
           !store(&d,0x99de0,object+0x28,4,(value>>16)&15))goto stopped;
        break;
    case 0x99de8:result->value=UINT32_C(0x80000003);break;
    case 0x99df0: /* command8: copy raw metadata-table entry, not a call */
        if(!load(&d,0xa5260,object,8,&base)||
           !load(&d,0xa5268,base+(arg2<<3),8,&value)||
           !store(&d,0xa526c,arg3,8,value))goto stopped;
        break;
    case 0x99df8: /* command20: X3=0 controls +40; X3 bit0 controls +80 */
        if(!arg3){
            if(!read_control(&d,object,&base,&value))goto stopped;
            value=arg2?(value|1):(value&UINT32_C(0xfffffffe));
            if(!store(&d,0x99e2c,base+0x40,4,value))goto stopped;
        }else if(arg3&1){
            if(!load(&d,0x99e00,object+8,8,&base)||!load(&d,0x99e08,base+0x80,4,&value))goto stopped;
            value=arg2?(value|1):(value&UINT32_C(0xfffffffe));
            if(!store(&d,0x99e54,base+0x80,4,value))goto stopped;
        }
        break;
    case 0x99e18: /* command21 */
        if(!read_control(&d,object,&base,&value))goto stopped;
        value=(value&UINT32_C(0xffff00ff))|((arg2&255)<<8);
        if(!store(&d,0x99e2c,base+0x40,4,value))goto stopped;
        break;
    case 0x99e24: /* command23 */
        if(!read_control(&d,object,&base,&value))goto stopped;
        value=(value&UINT32_C(0xfff0ffff))|((arg2&15)<<16);
        if(!store(&d,0x99e2c,base+0x40,4,value))goto stopped;
        break;
    case 0x99e30:break; /* commands2/3/22 */
    default:result->status=6;result->stop=0x99da4;result->missing=entry;goto stopped;
    }
returned:result->stop=registers[30];
stopped:return (int)result->status;
}
