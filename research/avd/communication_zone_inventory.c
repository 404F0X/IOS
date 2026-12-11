/* zone_create_find/defaults semantics; explicit initially-empty component. */
#include <stdint.h>
#include <string.h>
static void w(void *p,unsigned off,uint32_t v){memcpy((char *)p+off,&v,4);}
static void q(void *p,unsigned off,uint64_t v){memcpy((char *)p+off,&v,8);}
static void defaults(unsigned char *z,uint64_t address){
    uint32_t flags;memcpy(&flags,z+0x3c,4);
    w(z,0x84,UINT32_MAX);w(z,0x3c,flags|0x400);
    w(z,0x80,0x144);w(z,0x60,0x144);
    q(z,0x50,0);q(z,0x48,0);q(z,0x58,address+0x50);
}
uint64_t zone_find_empty(unsigned char *array,uint64_t base,uint32_t maximum,
    uint16_t *count,uint16_t *used,uint64_t *lock,uint32_t *preempt,uint64_t thread){
    if(*count||*used||*lock||*preempt||maximum<39)return 0;
    ++*preempt;*lock=thread;
    for(unsigned i=0;i<38;i++)defaults(array+i*0xc0,base+i*0xc0);
    *count=38;
    unsigned zid=*count;
    defaults(array+zid*0xc0,base+zid*0xc0);++*count;++*used;
    *lock=0;--*preempt;
    return base+zid*0xc0;
}
