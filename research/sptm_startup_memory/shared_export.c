/* SPTM75e14 constructor's metadata publication suffix. No table is invented:
 *88770 and its actual allocator/mapping callees own all source globals/rows. */
#include "shared_export.h"

int sptm_shared_export(const struct sptm_export_services *s,uint64_t b,
                       struct sptm_export_result *o) {
    uint64_t a=b+0xa5018,x,y;int rc;
    o->stop_pc=0;o->fault_pc=0;
#define R(off,n,dst,pc) do { \
    uint8_t q[8]={0};rc=s->read(s->context,b+(off),q,(n)); \
    if(rc){o->fault_pc=b+(pc);return rc;} \
    (dst)=0;for(unsigned i=0;i<(n);i++)(dst)|=(uint64_t)q[i]<<(8*i); \
} while(0)
#define W(off,n,val,pc) do { \
    uint64_t v=(val);uint8_t q[8]; \
    for(unsigned i=0;i<(n);i++)q[i]=(uint8_t)(v>>(8*i)); \
    rc=s->write(s->context,a+(off),q,(n)); \
    if(rc){o->fault_pc=b+(pc);return rc;} \
} while(0)
    R(0x58220,1,x,0x76028);W(0xc0,1,x,0x7602c);
    R(0x59328,4,x,0x76034);W(0x68,4,x,0x76038);
    W(0xc8,8,b+0x9c020,0x76044);W(0xc4,4,0,0x76048);
    W(0xd0,4,3,0x76050);
    W(0xd8,8,b+0xa5a58,0x76064);W(0xe0,8,b+0xa5a60,0x76064);
    R(0x5bb40,8,x,0x76068);R(0x5bb48,8,y,0x76070);
    W(0xe8,8,x,0x76074);W(0xf0,8,y,0x76074);
    R(0x59228,8,x,0x76078);R(0xa5e20,8,y,0x76080);
    W(0xf8,8,x,0x76084);W(0x100,8,y,0x76084);
    R(0x5bb30,8,x,0x7608c);R(0x594e0,8,y,0x76094);
    W(0x108,8,x,0x76098);W(0x110,8,y,0x76098);
    R(0x594c8,4,x,0x760a8);W(0x128,4,x,0x760ac);
    R(0x594d0,8,x,0x760b4);R(0x59130,8,y,0x760bc);
    W(0x130,8,x,0x760c0);W(0x138,8,y,0x760c0);
    R(0x59138,4,x,0x760c8);W(0x140,4,x,0x760cc);
    W(0x118,8,b+0x5c758,0x760d8);W(0x120,8,0,0x760d8);
    W(0x148,8,b+0x9c014,0x760e4);W(0x150,8,b+0x59280,0x760e4);
    W(0x158,4,10,0x760ec);
    o->stop_pc=b+0x760f0;return 0;
#undef R
#undef W
}
