/* Source model: xnu-10063.141.1 IORegistryEntry::{initialize,makePlane},
 * OSDictionary/OSSymbol ownership, plus recovered H11 initializer prefix.
 * PAC tokens are supplied from the independent existing QARMA implementation.
 * No native allocator, SMR or lock success is modeled. */
#include <stdint.h>
#include <string.h>
static void u32(unsigned char *p, unsigned o, uint32_t v) { memcpy(p+o,&v,4); }
static void u64(unsigned char *p, unsigned o, uint64_t v) { memcpy(p+o,&v,8); }

void dt_plane(unsigned char *p, uint64_t vptr, const uint64_t *keys)
{
    memset(p,0,64);u64(p,0,vptr);
    /* Local makePlane ownership plus one collection ownership. */
    u32(p,8,1+0x10001);
    for(unsigned i=0;i<5;i++)u64(p,16+8*i,keys[i]);
}
void dt_symbol(unsigned char *p,uint64_t vptr,uint64_t chars,
    uint32_t length,uint32_t nocopy,uint32_t refs)
{
    memset(p,0,32);u64(p,0,vptr);u32(p,8,refs);
    u32(p,12,((length+1)<<14)|2|(nocopy?1:0));u64(p,16,chars);
}
void dt_dictionary(unsigned char *p,uint64_t vptr,uint64_t data,
    uint32_t capacity,uint32_t refs)
{
    memset(p,0,40);u64(p,0,vptr);u32(p,8,refs);u32(p,12,1);
    u32(p,20,1);u32(p,24,capacity);u32(p,28,capacity);u64(p,32,data);
}
void dt_root(unsigned char *p,uint64_t vptr,uint64_t expansion,
    uint64_t registry,uint64_t property)
{
    memset(p,0,40);u64(p,0,vptr);u32(p,8,1);
    u64(p,16,expansion);u64(p,24,registry);u64(p,32,property);
}
void dt_expansion(unsigned char *p,uint64_t lock)
{
    memset(p,0,32);u64(p,0,lock);u64(p,8,UINT64_C(0x100000100));
}
void dt_driver_prefix(unsigned char *out,const unsigned char *in,unsigned size,
    const unsigned char *literal)
{
    memcpy(out,in,size);out[0xe148]=1;
    u64(out,0x3554,UINT64_C(0x800000008));u32(out,0x355c,0x40);
    memcpy(out+0x3564,literal,16);u32(out,0x468,0);u32(out,0x3578,0x200000);
}
