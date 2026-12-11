/* Independent readable data semantics of SPTM8c4f0. No PC dispatcher. */
#include <stdint.h>
#include <string.h>
typedef struct {
    uint32_t result; /*0 returned,1 diagnostic,2 missing kind,3 missing half,4 missing release*/
    uint32_t operation; /*0 none,1 fetch-sub2-release,2 store0-release*/
    uint32_t old_value,new_value;
} ReleaseResult;
void frame_release_reference(uint8_t record[16],uint16_t defined,int release_enabled,
                             ReleaseResult *r) {
    memset(r,0,sizeof *r);
    if(!(defined&(1u<<2))){r->result=2;return;}
    unsigned kind=record[2];
    if(kind<=54&&((UINT64_C(0x40000006000000)>>(kind&63))&1))return;
    if(!release_enabled){r->result=4;return;}
    if((UINT64_C(0xc41000070)>>(kind&63))&1){
        r->operation=2;r->new_value=0;
        __atomic_store_n((uint16_t *)record,0,__ATOMIC_RELEASE);
        return;
    }
    if((defined&3)!=3){r->result=3;return;}
    r->operation=1;
    r->old_value=__atomic_fetch_add((uint16_t *)record,(uint16_t)-2,__ATOMIC_RELEASE);
    r->new_value=(r->old_value-2)&0xffff;
    /* The real RMW occurs before rejecting an odd or zero previous state. */
    if(!r->old_value||(r->old_value&1))r->result=1;
}
