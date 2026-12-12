#include "mmu_runtime_channel_callbacks.h"
#include <string.h>
int runtime_channel_callbacks_reference(const mapper_bus*bus,mapper_word entry,
    const mapper_word arguments[8],mapper_word ret,channel_callbacks_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->stop=entry;
    if(!bus||!arguments||(entry!=0x7314&&entry!=0x3c03c)||
       (entry==0x7314&&ret!=0x7370)){out->status=4;out->missing=entry;return 4;}
    memcpy(out->arguments,arguments,sizeof(out->arguments));
    mapper_word*a=out->arguments;
    if(entry==0x7314){
        /* ADR/MOV/ADRP/ADD at7324..7364, without a guessed callback. */
        a[2]=0x58dc;a[3]=0x5940;a[5]=0x61d0;a[6]=0x6234;
        a[0]=0x7b24;a[1]=0x7b28;a[4]=0x4b81b0;
    }
    const mapper_word addresses[8]={0x50be48,0x50be50,0x50be78,0x50be80,
        0x50be58,0x50be60,0x50be68,0x50be70};
    const mapper_word pcs[8]={0x3c044,0x3c044,0x3c048,0x3c048,
        0x3c04c,0x3c04c,0x3c050,0x3c050};
    const mapper_word values[8]={a[0],a[1],a[3],a[4],0,a[5],a[6],a[2]};
    out->value=a[0];
    for(unsigned i=0;i<8;i++){
        if(!bus->write||!bus->write(bus->opaque,pcs[i],addresses[i],8,values[i])){
            out->status=2;out->stop=pcs[i];out->missing=addresses[i];out->width=8;return 2;
        }
        out->writes++;
    }
    out->returned=1;out->stop=ret;return 0;
}
