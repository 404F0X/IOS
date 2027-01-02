/* Source-level zone_create_ext prefix for the selected IOBuffer normal path.
 * Inputs are caller size/name and preexisting component descriptor/CPU ordinal.
 * No successful allocator, VM object or final z_self is manufactured here.
 */
#include <stdint.h>
#include <string.h>
static void word(void *p,unsigned off,uint32_t v){memcpy((char *)p+off,&v,4);}
static void half(void *p,unsigned off,uint16_t v){memcpy((char *)p+off,&v,2);}
static void quad(void *p,unsigned off,uint64_t v){memcpy((char *)p+off,&v,8);}
uint32_t sysctl_dispatch_completion(void){return 15;}
int zone_phase_prefix(unsigned char zone[0xc0],uint64_t name,uint64_t size,
    uint64_t flags,uint64_t array,uint64_t address,uint64_t stats,int16_t ordinal){
    if(flags!=UINT64_C(0x2000000)||!size||size>4096||address<array)return -1;
    /* Public source: names are retained before LOCKDOWN; startup stats are
     * used while the permanent per-CPU zone has no z_self. */
    quad(zone,0x10,name);
    quad(zone,8,stats+((address-array)/0xc0)*32-(int64_t)ordinal*0x4000);
    uint64_t granule=0x4000;
    uint64_t frag=(granule%size)*100/granule;
    for(uint64_t n=0x8000;n<=0x8000;n+=0x4000){
        uint64_t next=(n%size)*100/n;
        if(next<frag){frag=next;granule=n;}
    }
    half(zone,0x34,(uint16_t)size);
    half(zone,0x38,(uint16_t)(granule/0x4000));
    quad(zone,0x28,UINT32_MAX/size+1);
    word(zone,0x30,(uint32_t)(UINT32_MAX/size+1));
    half(zone,0x3a,(uint16_t)(granule/size));
    half(zone,0x36,(uint16_t)(granule%size));
    uint32_t bits;memcpy(&bits,zone+0x3c,4);
    word(zone,0x3c,bits|UINT32_C(0x80000000)); /* z_tbi_tag */
    return 0;
}
int zone_self_publish(unsigned char zone[0xc0],uint64_t address,uint32_t *preemption,
                      uint16_t security){
    if((security&0x300)==0x200)return -1; /* separate data-heap policy */
    uint32_t ticket;memcpy(&ticket,zone+0x80,4);
    if((uint8_t)(ticket>>16)!=(uint8_t)(ticket>>24))return -2;
    ++*preemption;
    word(zone,0x80,ticket+UINT32_C(0x01000000));
    quad(zone,0,address);
    return 0; /* actual unlock function follows this source-level prefix */
}
int zone_unlock_and_metaclass_return(unsigned char zone[0xc0],uint32_t *preemption,
    uint64_t address,uint64_t *zone_global,unsigned char meta[40],uint64_t vptr){
    if(!*preemption)return -1;
    ++zone[0x82]; /* current ticket: release store, no contended waiter */
    --*preemption;
    *zone_global=address;
    quad(meta,0,vptr);
    return 0;
}
void iobuffer_zone_allocation_request(const unsigned char zone[0xc0],uint64_t request[3]){
    memcpy(&request[0],zone,8);memcpy(&request[1],zone+8,8);
    request[2]=4; /* WithZone allocation wrapper's actual Z_ZERO request */
}
int zone_empty_uncached_allocation(unsigned char zone[0xc0],uint32_t *preemption){
    uint64_t cache;uint32_t ticket,available,wired;
    memcpy(&cache,zone+0x40,8);
    memcpy(&available,zone+0xa8,4);memcpy(&wired,zone+0xb0,4);
    memcpy(&ticket,zone+0x80,4);
    if(cache||available||wired||(uint8_t)(ticket>>16)!=(uint8_t)(ticket>>24))return -1;
    ++*preemption;
    word(zone,0x80,ticket+UINT32_C(0x01000000));
    return 0; /* caller must enter the real zone_expand_locked producer next */
}
int zone_begin_expansion(unsigned char zone[0xc0],uint32_t *preemption,uint64_t stack_expander,
                         unsigned char context[24],uint64_t thread,uint16_t options){
    uint64_t old;memcpy(&old,zone+0x20,8);
    if(old||!*preemption||(options&4))return -1;
    /* Selected IOBuffer zone ID38 is outside the target's VM-support zone
     * interval; the source does not grant this thread VMPRIV. */
    memset(context,0,24);quad(context,8,thread);
    quad(zone,0x20,stack_expander);
    ++zone[0x82]; /* zone_unlock before VM allocation */
    --*preemption;
    return 0;
}
