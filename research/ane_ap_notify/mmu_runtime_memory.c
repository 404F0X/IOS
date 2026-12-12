#include "mmu_runtime_memory.h"
#include <string.h>

static int fill_write(const mapper_bus *bus,runtime_memory_result *out,
    mapper_word pc,mapper_word address,unsigned width,mapper_word value)
{
    if(!bus||!bus->write||!bus->write(bus->opaque,pc,address,width,value)){
        out->status=2;out->stop=pc;out->missing=address;out->width=width;return 0;
    }
    out->writes++;return 1;
}
static int fill64(const mapper_bus *bus,runtime_memory_result *out,
    mapper_word pc,mapper_word address,mapper_word pattern)
{
    for(unsigned i=0;i<64;i+=8)
        if(!fill_write(bus,out,pc+(i/16)*4,address+i,8,pattern))return 0;
    return 1;
}
int runtime_memory_fill(const mapper_bus *bus,mapper_word destination,
    mapper_word byte,mapper_word length,mapper_word return_pc,
    runtime_memory_result *out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->value=destination;
    mapper_word pattern=(byte&255)*UINT64_C(0x0101010101010101),p=destination,n=length;
    if(n<64){
        while(n>=8){if(!fill_write(bus,out,0x936a8,p,8,pattern))return out->status;p+=8;n-=8;}
        while(n){if(!fill_write(bus,out,0x936bc,p,1,pattern&255))return out->status;p++;n--;}
    }else{
        mapper_word first,loop,tail;
        unsigned zva=n>=1024&&!pattern;
        if(n<1024){first=0x93648;loop=0x93670;tail=0x93690;}
        else if(zva){first=0x93560;loop=0x93588;tail=0x9359c;}
        else{first=0x935e8;loop=0x93610;tail=0x93630;}
        if(!fill64(bus,out,first,p,pattern))return out->status;
        mapper_word q=(p+64)&~UINT64_C(63),end=p+n,remaining=end-(q+64);
        if(end>q+64)for(;;){
            if(zva){
                mapper_word result=0;
                if(!bus||!bus->action||!bus->action(bus->opaque,10,loop,q,&result)){
                    out->status=3;out->stop=loop;out->missing=q;out->width=64;return 3;
                }
                out->actions++;
            }else if(!fill64(bus,out,loop,q,pattern))return out->status;
            q+=64;mapper_word before=remaining;remaining-=64;if(before<=64)break;
        }
        q+=remaining;if(!fill64(bus,out,tail,q,pattern))return out->status;
    }
    out->returned=1;out->stop=return_pc;return 0;
}
