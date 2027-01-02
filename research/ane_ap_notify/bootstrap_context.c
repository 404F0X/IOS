#include <stdint.h>
#include <string.h>

/* Original first-thread9b37c..39c, before native CurrentEL read9b3a0. */
void bootstrap_context_prefix(void *destination,uint64_t argument,uint64_t entry)
{
    uint8_t *p=destination;
    uint64_t lr=UINT64_C(0x7777777777777700);
    uint32_t cpacr=0x300000;
    memset(p,0,0x348);
    memcpy(p,&argument,8);
    memcpy(p+8,&entry,8);
    memcpy(p+0xe8,&lr,8);
    memcpy(p+0x110,&cpacr,4);
}

/* Native9b28c/29c/330..378 before ready registration or CPU profile. */
void bootstrap_context_record(void *destination,uint64_t record,uint64_t context,
                              uint64_t name,uint64_t stack,uint64_t size,
                              uint64_t accounting,uint8_t priority)
{
    uint8_t *p=destination;
    uint16_t state=0x100;
    uint64_t tls=record+0x50;
    memset(p,0,0xb0);
    memcpy(p+0x20,&name,8);
    p[0x28]=p[0x29]=priority;
    memcpy(p+0x2a,&state,2);
    memcpy(p+0x38,&stack,8);
    memcpy(p+0x40,&size,8);
    memcpy(p+0x48,&context,8);
    memcpy(p+0x70,&tls,8);
    memcpy(p+0xa8,&accounting,8);
}
