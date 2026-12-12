#include "mmu_runtime_channel_cache_maintained.h"
#include <string.h>
typedef mapper_word U;
typedef struct {unsigned kind;U pc,operand;} Request;
static const Request domain[]={
    {12,0x93068,0},{8,0x9306c,UINT64_C(0xd5390027)},
    {9,0x930a8,0},{4,0x930ac,0},{8,0x930b0,UINT64_C(0xd5390004)},
    {11,0x93110,0},{9,0x93154,0},{3,0x93158,0}
};
typedef struct {const mapper_bus *bus;channel_cache_maintained_result*out;} Bridge;
static int read_bus(void*opaque,U pc,U address,unsigned width,U*out){
    Bridge*b=opaque;return b->bus&&b->bus->read&&b->bus->read(b->bus->opaque,pc,address,width,out);
}
static int physical_bus(void*opaque,U pc,U address,unsigned width,U*out){
    Bridge*b=opaque;return b->bus&&b->bus->physical&&b->bus->physical(b->bus->opaque,pc,address,width,out);
}
static int write_bus(void*opaque,U pc,U address,unsigned width,U value){
    Bridge*b=opaque;return b->bus&&b->bus->write&&b->bus->write(b->bus->opaque,pc,address,width,value);
}
static int action_bus(void*opaque,unsigned kind,U pc,U operand,U*out){
    Bridge*b=opaque;U n=b->out->accepted_requests;
    unsigned bound=(n>0&&n<8)||pc==0x93068||kind==CHANNEL_CACHE_DC||kind==CHANNEL_CACHE_DMB||kind==MAPPER_DSB;
    if(bound){
        if(n>=8||domain[n].kind!=kind||domain[n].pc!=pc||domain[n].operand!=operand)return 0;
    }
    if(!b->bus||!b->bus->action||!b->bus->action(b->bus->opaque,kind,pc,operand,out))return 0;
    if(bound){b->out->accepted_requests++;b->out->request_domain_completed=b->out->accepted_requests==8;}
    return 1;
}
int runtime_channel_cache_maintained_reference(const mapper_bus*bus,U environment,
    const U callbacks[8],U entry,const U registers[31],U sp,U ret,U daif,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,channel_cache_maintained_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));Bridge bridge={bus,out};
    mapper_bus guarded={&bridge,read_bus,physical_bus,write_bus,action_bus};
    return runtime_channel_cache_initialized_reference(&guarded,environment,callbacks,entry,registers,sp,ret,daif,
        profile,invoke,opaque,&out->initialized);
}
