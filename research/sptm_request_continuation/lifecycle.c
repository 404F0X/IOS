/* Independent main-region acquire -> access -> release semantics. */
#include <stdint.h>
#include <string.h>
typedef struct {
    uint32_t status,acquire_old,acquired,released,kind;
    uint64_t metadata;
} Lifecycle;
/* Missing bits: low1, high2, metadata-base4, counter8, kind16. */
void metadata_lifecycle(uint8_t record[16],uint64_t low,uint64_t high,
                        uint64_t base,uint64_t physical,unsigned missing,Lifecycle *r){
    memset(r,0,sizeof *r);
    if(missing&3){r->status=1;return;}
    if(!(low<=physical&&physical<high)){r->status=2;return;}
    if(missing&4){r->status=1;return;}
    r->metadata=base+(uint64_t)(uint32_t)((physical-low)>>14)*16;
    if(missing&8){r->status=1;return;}
    r->acquire_old=__atomic_fetch_add((uint16_t*)record,2,__ATOMIC_ACQUIRE);
    r->acquired=(r->acquire_old+2)&65535;
    if(r->acquire_old>0xffe9||(r->acquire_old&1)){r->status=3;return;}
    if(missing&16){r->status=1;return;}
    r->kind=record[2];
    unsigned exclusive=(UINT64_C(0xc41000070)>>(r->kind&63))&1;
    if(exclusive){
        uint16_t expected=2;
        if(!__atomic_compare_exchange_n((uint16_t*)record,&expected,1,0,
                                       __ATOMIC_RELAXED,__ATOMIC_RELAXED)){
            r->status=3;return;
        }
        r->acquired=1;
    }
    /* The target acquire's own kind access selects shared/exclusive use. */
    if(r->kind<=54&&((UINT64_C(0x40000006000000)>>(r->kind&63))&1)){}
    else if(exclusive)__atomic_store_n((uint16_t*)record,0,__ATOMIC_RELEASE);
    else{
        uint16_t old=__atomic_fetch_add((uint16_t*)record,(uint16_t)-2,__ATOMIC_RELEASE);
        if(!old||(old&1))r->status=3;
    }
    memcpy(&r->released,record,2);
}
