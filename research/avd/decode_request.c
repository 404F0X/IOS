/* Source-readable request ABI and generic DECODE construction.
 * A software caller owns request/descriptor values. Target code copies the
 * complete72B request and constructs the80B command. No frame/IOVA is invented.
 */
#include <stdint.h>
#include <string.h>
static uint32_t u32(const uint8_t *p){uint32_t x;memcpy(&x,p,4);return x;}
static uint64_t u64(const uint8_t *p){uint64_t x;memcpy(&x,p,8);return x;}
static void p16(uint8_t *p,uint16_t x){memcpy(p,&x,2);}
static void p32(uint8_t *p,uint32_t x){memcpy(p,&x,4);}
static void p64(uint8_t *p,uint64_t x){memcpy(p,&x,8);}

void decode_request_construct(uint8_t request[72],uint8_t descriptor[20],
    uint64_t client,uint64_t descriptor_address,uint32_t tag,uint32_t parameter,
    uint32_t slot,uint32_t context,uint32_t flag,uint32_t codec,uint32_t word3)
{
    /* Explicit new software caller ABI, including all reserved zero bytes. */
    memset(request,0,72);memset(descriptor,0,20);
    p64(request,client);p32(request+8,tag);p64(request+0x10,descriptor_address);
    p32(request+0x18,parameter);p32(request+0x1c,slot);
    p32(request+0x20,context);p32(request+0x24,1);request[0x28]=(uint8_t)flag;
    p32(descriptor+4,codec);p32(descriptor+0x10,word3);
}

int decode_acquire(uint8_t communication[0x8e0],uint32_t tag,
    uint32_t *slot,uint64_t *host,uint32_t *policy)
{
    *slot=UINT32_MAX;*host=0;*policy=u32(communication+0x570);
    for(unsigned i=0;i<8;i++){
        if(communication[0x574+i])continue;
        *slot=i;*host=u64(communication+0x138+i*0x88);
        communication[0x574+i]=1;p32(communication+0x57c+i*4,tag);return 0;
    }
    return (int)UINT32_C(0xe00002d5);
}

int decode_generic(uint8_t communication[0x8e0],const uint8_t request[72],
    const uint8_t descriptor[20],uint8_t prefix[80],uint64_t *host,
    uint32_t *packet_slot)
{
    unsigned slot=u32(request+0x1c);if(slot>=8)return -1;
    if(u32(communication+0x57c+4*slot)!=u32(request+8))return -2;
    communication[0x574+slot]=1;
    uint32_t header=(u32(request+8)<<16)|((u32(descriptor+4)&15)<<10)|1;
    if(request[0x28])header|=0x200;
    memset(prefix,0,80);p32(prefix,header);p16(prefix+4,(uint16_t)slot);
    uint32_t counter=u32(communication+0x5c0),modulus=u32(communication+0x5b8);
    p16(prefix+6,(uint16_t)counter);p32(prefix+12,u32(descriptor+0x10));
    counter++;if(modulus)counter%=modulus; /* A64 UDIV-by-zero returns0. */
    p32(communication+0x5c0,counter);
    *packet_slot=u32(communication+0x114);
    memcpy(communication+0x5d0+*packet_slot*96,prefix,80);
    p32(communication+0x114,(*packet_slot+1)&7);
    *host=u64(communication+0x138+slot*0x88);
    p32(communication+0x5bc,(u32(communication+0x5bc)+1)&7);
    return 0;
}

int decode_transport(uint64_t packet,uint32_t slot,uint64_t provider,
    uint32_t header,const uint64_t args[3],uint64_t after,uint32_t remaining)
{
    return args[0]==provider && args[1]==(uint32_t)(0x1092cf4+slot*96) &&
        args[2]==header && after==packet+4 && remaining==24;
}
