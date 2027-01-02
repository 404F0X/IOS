/* Readable wrapper/inner constructor and pending DECODE prefix semantics. */
#include <stdint.h>
#include <string.h>
static uint32_t g32(const uint8_t*p){uint32_t v;memcpy(&v,p,4);return v;}
static void p16(uint8_t*p,uint16_t v){memcpy(p,&v,2);}
static void p32(uint8_t*p,uint32_t v){memcpy(p,&v,4);}
static void p64(uint8_t*p,uint64_t v){memcpy(p,&v,8);}
static void mark(uint8_t*v,unsigned a,unsigned n){memset(v+a,1,n);}

void wrapper_model(uint8_t o[0x268],uint8_t valid[0x268],uint8_t queue[0x4800],
    uint64_t vptr,uint64_t driver,uint64_t controller,uint64_t lock,
    uint64_t storage,uint64_t communication)
{
    memset(o,0,0x268);memset(valid,0,0x268);memset(queue,0,0x4800);
    p64(o,vptr);mark(valid,0,8);
    p64(o+0x248,driver);p64(o+0x250,controller);mark(valid,0x248,16);
    p64(o+0x18,lock);p64(o+0x20,storage);mark(valid,0x18,16);
    p32(o+0x28,256);p32(o+0x2c,255);mark(valid,0x28,8);
    for(unsigned i=0;i<256;i++)p32(queue+i*72+8,UINT32_MAX);
    mark(valid,0x40,0x200);
    for(unsigned i=0;i<32;i++)p32(o+0x40+i*16+8,UINT32_MAX);
    mark(valid,0x30,8);mark(valid,0x38,4);mark(valid,0x10,4);
    mark(valid,0x240,4);mark(valid,0x260,4);
    p64(o+8,communication);mark(valid,8,8);o[0x258]=1;valid[0x258]=1;
}

void inner_model(uint8_t *o,uint64_t size,uint64_t vptr,uint64_t provider,
    const uint8_t table[96],const uint8_t constant[8],uint64_t static_names)
{
    memset(o,0,(size_t)size);p64(o,vptr);p64(o+0x198,provider);
    uint32_t base=0x1080000;
    p32(o+8,base);p32(o+12,base);p32(o+16,0x10000);
    p32(o+20,base+0x10000);p32(o+24,0x10000);p64(o+32,static_names);
    memcpy(o+0x28,constant,8);
    for(unsigned i=0;i<24;i++)p32(o+0x30+i*4,base+g32(table+4*i));
    p32(o+0x90,base+0x2009c);
}

int wrapper_decode_prefix(uint8_t communication[0x8e0],const uint8_t r[72],
    const uint8_t d[20],uint8_t prefix[80],uint32_t modulus)
{
    unsigned slot=g32(r+0x1c);if(slot>=8||modulus==0)return -1;
    if(g32(communication+0x57c+4*slot)!=g32(r+8))return -2;
    communication[0x574+slot]=1;p32(communication+0x5b8,modulus);
    uint32_t header=(g32(r+8)<<16)|((g32(d+4)&15)<<10)|1;
    if(r[0x28])header|=0x200;
    memset(prefix,0,80);p32(prefix,header);p16(prefix+4,(uint16_t)slot);
    uint32_t count=g32(communication+0x5c0);p16(prefix+6,(uint16_t)count);
    p32(prefix+12,g32(d+0x10));p32(communication+0x5c0,(count+1)%modulus);
    unsigned tail=g32(communication+0x114);
    memcpy(communication+0x5d0+tail*96,prefix,80);
    p32(communication+0x114,(tail+1)&7);
    /* Producer has NOT returned from enqueue/kick; +5bc is unchanged. */
    return 0;
}
