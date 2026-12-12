#include "mmu_runtime_channel_alignment.h"
#include <string.h>

int runtime_channel_alignment_reference(const mapper_bus*bus,mapper_word entry,
    mapper_word ret,channel_alignment_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->stop=entry;
    if(!bus||(entry!=0x9595c&&entry!=0x3b590&&entry!=0x2b86c)||
       (entry==0x2b86c&&ret!=0x2b878)){out->status=4;out->missing=entry;return 4;}
    mapper_word value=0;
    if(!bus->read||!bus->read(bus->opaque,0x95960,0xd9d7c,4,&value)){
        out->status=1;out->stop=0x95960;out->missing=0xd9d7c;out->width=4;return 1;
    }
    out->reads++;out->value=(uint32_t)value;
    if(entry==0x2b86c){
        if(!bus->write||!bus->write(bus->opaque,0x2b874,0x508710,8,out->value)){
            out->status=2;out->stop=0x2b874;out->missing=0x508710;out->width=8;return 2;
        }
        out->writes++;
    }
    out->stop=ret;out->returned=1;return 0;
}
