/* Independent 93d98 request-loop segment, including peripheral lookup. */
#include <stdint.h>
#include <string.h>
typedef struct{uint32_t status,index,searched,before,acquired,after,kind;uint64_t metadata,next_pte;}Result;
void request_metadata(uint8_t table[32],uint64_t base,uint64_t pte_slot,uint64_t pte,
                      int flags_present,Result*r){
    memset(r,0,sizeof*r);r->next_pte=pte_slot;
    if((pte&3)!=3){r->status=2;r->next_pte+=8;return;}
    uint64_t physical=pte&UINT64_C(0xfffffffff000);
    if(!flags_present){r->status=1;return;}
    uint32_t pfn=(uint32_t)(physical>>14);uint8_t*record=0;
    for(unsigned i=0;i<2;i++){
        uint32_t start;uint16_t span;memcpy(&start,table+i*16+8,4);memcpy(&span,table+i*16+12,2);
        r->searched++;
        if((uint32_t)(start+span)>pfn&&(uint32_t)(pfn+1)>start){record=table+i*16;r->index=i;break;}
    }
    if(!record){r->status=3;return;}
    r->metadata=base+r->index*16;
    /* 8c394..39c returns directly for an outside-main-region PA. The
       peripheral lookup does not take the main-region reference/lock. */
    memcpy(&r->before,record,2);r->acquired=r->before;
    r->kind=record[2];
    int exclusive=(UINT64_C(0xc41000070)>>(r->kind&63))&1;
    /* Real caller93dc4 separates the page-table-removal kind20 path. */
    if(r->kind==20){r->status=4;return;}
    if(r->kind<=54&&((UINT64_C(0x40000006000000)>>(r->kind&63))&1)){}
    else if(exclusive)__atomic_store_n((uint16_t*)record,0,__ATOMIC_RELEASE);
    else{
        uint16_t old=__atomic_fetch_add((uint16_t*)record,(uint16_t)-2,__ATOMIC_RELEASE);
        if(!old||(old&1)){r->status=3;return;}
    }
    memcpy(&r->after,record,2);r->next_pte+=8;
    r->status=2; /* request reaches real DSB ISHST, whose domain is missing */
}
