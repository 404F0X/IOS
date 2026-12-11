#include "mmu_runtime_sync.h"
#include <string.h>

int runtime_sync_reference(const mapper_bus *bus,mapper_word object,
    mapper_word return_pc,mapper_word daif,unsigned execution_profile,
    runtime_sync_result *out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->object=object;out->daif=daif;
    out->stop=0x9a97c;out->status=4;
    if(!bus||execution_profile!=RUNTIME_SYNC_SERIALIZED_SINGLE_PE||
       (daif&~UINT64_C(0x3c0)))return out->status;

    /* 9A994/998 select expected=0, desired=1; 9A99C is plain CAS,
     * without acquire/release suffix. Unaligned atomic access is not modeled
     * as an ordinary unaligned load/store. */
    out->stop=0x9a99c;out->desired=1;
    if(object&7){out->missing=object;out->width=8;return out->status;}
    mapper_word old;
    if(!bus->read||!bus->read(bus->opaque,0x9a99c,object,8,&old)){
        out->status=1;out->missing=object;out->width=8;return out->status;
    }
    out->reads++;out->observed=old;out->observed_valid=1;out->cas_attempts++;
    if(old==0){
        if(!bus->write||!bus->write(bus->opaque,0x9a99c,object,8,1)){
            out->status=2;out->missing=object;out->width=8;return out->status;
        }
        out->writes++;out->cas_stored=1;
    }

    /* 9A9A0/A4 produce W22=20001 even when CAS stores 1 successfully.
     * Both old==0 and unsigned old<4 return that value. Pointer-bearing
     * states call 9AAAC through 9A9BC; its scheduler/IRQ lifecycle is not
     * replaced with success here. */
    if(old>=4){out->stop=0x9a9bc;return out->status;}
    out->value=0x20001;out->stop=return_pc;out->status=0;out->returned=1;
    return 0;
}
