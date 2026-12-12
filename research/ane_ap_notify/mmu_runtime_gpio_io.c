#include "mmu_runtime_gpio_io.h"
#include <string.h>

int runtime_gpio_io_reference(const mapper_bus*bus,mapper_word entry,
    mapper_word object,mapper_word index,mapper_word value,
    mapper_word return_pc,gpio_io_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->value=object;
    unsigned setter=entry==0x8938;
    if(entry!=0x88d8&&!setter){out->status=4;out->stop=entry;out->missing=entry;return 4;}
    mapper_word pc=setter?0x8944:0x88e4,count=0,base=0;
    if(!bus||!bus->read||!bus->read(bus->opaque,pc,object+0x40,8,&count)){
        out->status=1;out->stop=pc;out->missing=object+0x40;out->width=8;return 1;
    }
    out->reads++;
    /* Original CMP X8,X1 / B.LS uses the full unsigned64-bit index/count. */
    if(count<=index){
        out->value=0xba03f;out->status=4;out->stop=setter?0x898c:0x892c;
        out->missing=0x291a4;return 4;
    }
    pc=setter?0x8950:0x88f0;
    if(!bus->read(bus->opaque,pc,object+0x48,8,&base)){
        out->status=1;out->stop=pc;out->missing=object+0x48;out->width=8;return 1;
    }
    out->reads++;mapper_word address=base+(index<<2);pc=setter?0x8954:0x88f4;
    if(setter){
        if(!bus->write||!bus->write(bus->opaque,pc,address,4,(uint32_t)value)){
            out->status=2;out->stop=pc;out->missing=address;out->width=4;return 2;
        }
        out->writes++;
    }else{
        mapper_word sample=0;
        if(!bus->read(bus->opaque,pc,address,4,&sample)){
            out->status=1;out->stop=pc;out->missing=address;out->width=4;return 1;
        }
        out->reads++;out->value=(uint32_t)sample;
    }
    out->stop=return_pc;out->returned=1;return 0;
}
