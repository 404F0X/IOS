#include <stdint.h>
#include <string.h>
#include "method_heap_lifetime.c"

static void cfg64(unsigned char *p,unsigned off,uint64_t value){memcpy(p+off,&value,8);}
static void cfg32(unsigned char *p,unsigned off,uint32_t value){memcpy(p+off,&value,4);}
static void cfg16(unsigned char *p,unsigned off,uint16_t value){memcpy(p+off,&value,2);}

/* Complete configuration object's initial fields, preserving the real base
 * constructor's object seed. VM construction has not returned at the AT stop. */
void bootstrap_configuration_initial(void *destination,const void *base_seed,
    const void *counts,const void *owner,uint64_t cookie)
{
    unsigned char *p=destination;
    memcpy(p,base_seed,0x2a8);
    cfg64(p,0,0xd4620);cfg64(p,0xc0,64);
    cfg64(p,0xd0,1024);cfg64(p,0xd8,1024);
    memcpy(p+0xe0,counts,16);memcpy(p+0xf0,owner,16);
    cfg64(p,0x128,1);cfg64(p,0x160,cookie);
    memset(p+0x58,0,0x30);memset(p+0x170,0,16);
    cfg64(p,0x198,0);cfg32(p,0x1a0,0);cfg64(p,0x1b0,64);
    cfg16(p,0x1b8,0);cfg64(p,0x1bc,0);cfg32(p,0x1c4,0);
    cfg64(p,0x1c8,UINT64_MAX);cfg16(p,0x1f0,UINT16_MAX);cfg32(p,0x1f4,0);
}

uint64_t bootstrap_configuration_query(uint64_t site,unsigned shift)
{
    return(site>>shift)<<shift;
}
