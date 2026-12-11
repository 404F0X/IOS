#include "mmu_runtime_device_chain.h"
#include <string.h>
typedef struct {const mapper_bus *bus;device_chain_result *out;} Chain;
static int chain_read(void *opaque,device_word pc,device_word address,unsigned width,device_word *value)
{
    Chain*c=opaque;
    return c->bus->read&&c->bus->read(c->bus->opaque,pc,address,width,value);
}
static int chain_write(void *opaque,device_word pc,device_word address,unsigned width,device_word value)
{
    Chain*c=opaque;
    return c->bus->write&&c->bus->write(c->bus->opaque,pc,address,width,value);
}
static int chain_invoke(void *opaque,device_word pc,device_word target,const device_word arguments[4],device_word *returned)
{
    Chain*c=opaque;device_chain_result*out=c->out;
    out->call_pc=pc;memcpy(out->arguments,arguments,sizeof(out->arguments));
    if(target!=0x9cd18)return 0;
    ++out->mapper_calls;
    int status=runtime_device_map(c->bus,arguments[0],arguments[1],out->ttbr,out->daif,&out->mapper);
    out->daif=out->mapper.daif;
    if(status)return 0;
    *returned=out->mapper.value;return 1;
}
int runtime_device_chain(const mapper_bus *bus,const mapper_word registers[31],
                         mapper_word ttbr,mapper_word daif,device_chain_result *out)
{
    if(!out)return DEVICE_INVALID_ARGUMENT;
    memset(out,0,sizeof(*out));out->ttbr=ttbr;out->daif=daif;
    if(!bus){out->status=DEVICE_INVALID_ARGUMENT;return out->status;}
    Chain chain={bus,out};
    out->status=runtime_device_dispatch_reference(registers,chain_read,chain_write,chain_invoke,&chain,&out->dispatch);
    out->stop=out->dispatch.stop;out->missing=out->dispatch.missing;out->missing_size=out->dispatch.missing_size;
    if(out->dispatch.status==5&&out->mapper.status){
        out->status=out->mapper.status;
        out->stop=out->mapper.stop;out->missing=out->mapper.address;out->missing_size=out->mapper.width;
    }
    return out->status;
}
