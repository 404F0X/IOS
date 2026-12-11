/* Independent source models: XNU10063.141.1 OSSet.cpp, OSArray.cpp,
 * OSOrderedSet.cpp, OSMetaClass.cpp, plus recovered H11 initializer stores.
 * Allocation addresses and independently computed PAC tokens are ABI inputs. */
#include <stdint.h>
#include <string.h>
static void p32(unsigned char *p,unsigned o,uint32_t v) { memcpy(p+o,&v,4); }
static void p64(unsigned char *p,unsigned o,uint64_t v) { memcpy(p+o,&v,8); }
static void p16(unsigned char *p,unsigned o,uint16_t v) { memcpy(p+o,&v,2); }

void collection_metadata(unsigned char *p,uint64_t vptr,uint64_t expansion,
    uint64_t super,uint64_t name,uint32_t size,uint32_t instances)
{
    memset(p,0,40);p64(p,0,vptr);p64(p,8,expansion);p64(p,16,super);
    p64(p,24,name);p32(p,32,size);p32(p,36,instances);
}
void collection_array(unsigned char *p,uint64_t vptr,uint64_t data,uint32_t capacity)
{
    memset(p,0,40);p64(p,0,vptr);p32(p,8,1);
    p32(p,24,capacity);p32(p,28,capacity?capacity:16);p64(p,32,data);
}
void collection_set(unsigned char *p,uint64_t vptr,uint64_t members)
{
    memset(p,0,32);p64(p,0,vptr);p32(p,8,1);p64(p,24,members);
}
void collection_ordered(unsigned char *p,uint64_t vptr,uint64_t data,uint64_t ordering)
{
    memset(p,0,72);p64(p,0,vptr);p32(p,8,1);p64(p,24,data);p64(p,32,ordering);
    p32(p,52,128);p32(p,56,128);
}
void collection_request_buffer(unsigned char *p)
{
    memset(p,0,256);p32(p,192,4);
}
void collection_driver(unsigned char *out,const unsigned char *in,unsigned size,
    const uint64_t *objects,const unsigned char *literal8,const unsigned char *literal16)
{
    static const unsigned ptrs[]={0x34f8,0x458,0x460,0x4d8,
        0x470,0x478,0x488,0x490,0x4b0,0x4b8,0x4c8,0x4d0,
        0x3508,0x3510,0x3518,0x3520,0x498,0xe158,0x4e0,0x34e0,0x438,0x4e8};
    static const unsigned bytes[]={0x35fe,0xcf,0x352e,0x94,0xc0,0xb8,0xe160,
        0x352c,0xdb,0x3634,0x8a,0x44c,0x98,0xdf,0x3a30,0x35ab,0x362a,
        0x3629,0x35a8,0x35a0,0x3588,0x3598,0x358b,0x3a60,0x8b,
        0x3550,0x274,0xdd,0xd4,0xb7,0xe126,0xb9,0xd7,0xda,0xd2,
        0x148,0x127};
    static const unsigned halves[]={0x35fc,0x3624,0xc2,0x99,0x260,0x95,
        0x3658,0x35a9,0x3589,0x34d4,0x34f0,0x125,0x3b00,0x35b0,0xd8,
        0xe124,0xd5,0xc4};
    static const unsigned words[]={0x118,0x430,0xa3,0xbc,0x9c,0x90,0x3528,
        0x1ec,0x3b18,0xe0a8,0x3ca0,0x3630,0x138,0x34d8,0xe128,
        0x3ab8,0xe14c,0xe150,0x35c4,0x300,0x318,0x330,0x144,0xb4,0x14c};
    static const unsigned quads[]={0x40c,0xa8,0x428,0x440,0x3c98,0x13c,0x2f0,
        0x3590,0x34e8,0x3a90,0x3aa0,0x3ab0,0x3ad0,0x268,0x480,0xe140,
        0x3530,0xe0d0,0xe228};
    memcpy(out,in,size);
    for(unsigned i=0;i<sizeof(ptrs)/sizeof(*ptrs);i++)p64(out,ptrs[i],objects[i]);
    for(unsigned i=0;i<sizeof(bytes)/sizeof(*bytes);i++)out[bytes[i]]=0;
    for(unsigned i=0;i<sizeof(halves)/sizeof(*halves);i++)p16(out,halves[i],0);
    for(unsigned i=0;i<sizeof(words)/sizeof(*words);i++)p32(out,words[i],0);
    for(unsigned i=0;i<sizeof(quads)/sizeof(*quads);i++)p64(out,quads[i],0);
    memset(out+0xe0b0,0,32);memset(out+0x2e0,0,16);
    memset(out+0x3a10,0,32);memset(out+0x3ac0,0,16);memset(out+0xe130,0,16);
    memset(out+0x35d0,0,16);memset(out+0x308,0,16);memset(out+0x320,0,16);
    memset(out+0x338,0,16);memset(out+0x34c4,0,16);
    memset(out+0x3660,0,0x260);memset(out+0xe180,0,0xa0);
    p64(out,0x3548,0x40000000);memcpy(out+0x3618,literal8,8);p32(out,0x3620,0x300);
    p32(out,0x1e8,0x80);p32(out,0xb0,0xea60);p16(out,0xcd,0x101);
    p32(out,0x3f8,UINT32_MAX);out[0xc6]=1;out[0x2c0]=1;p32(out,0x3a08,3);
    p32(out,0x35ac,1);p32(out,0x35a4,0x1388);p32(out,0x3560,1);p32(out,0x359c,0x32);
    out[0x134]=1;p32(out,0x120,3);p16(out,0x3a88,0x100);p32(out,0x270,0x14);
    p32(out,0x278,0x40006);p16(out,0x275,0x101);out[0xc9]=out[0xc8]=1;
    p16(out,0xca,0x101);out[0xcc]=1;memcpy(out+0x35b4,literal16,16);
    p32(out,0x130,UINT32_MAX);p16(out,0xe0e8,1);p16(out,0xd0,1);
    p16(out,0x3b28,0x100);p32(out,0x128,2);
}
