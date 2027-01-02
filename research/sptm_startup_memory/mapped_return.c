#include "mapped_return.h"
static int pair(const struct mapped_return_services *s,struct mapped_return_frame *f,
    uint64_t pc,uint64_t address,unsigned first,unsigned second) {
    uint8_t a[8],b[8];uint64_t x=0,y=0;
    if(!s->read)return 1;
    int rc=s->read(s->context,pc,address,a,8);if(rc)return rc;
    rc=s->read(s->context,pc,address+8,b,8);if(rc)return rc;
    for(unsigned i=0;i<8;i++){x|=(uint64_t)a[i]<<(i*8);y|=(uint64_t)b[i]<<(i*8);}
    /* Match the architectural pair: commit neither register on read failure. */
    f->x[first]=x;f->x[second]=y;return 0;
}
int sptm_mapped_return(const struct mapped_return_services *s,uint64_t b,
    struct mapped_return_frame *f,uint64_t *stop) {
    if(f->pc!=b+0x89a70){*stop=f->pc;return 1;}
    static const unsigned registers[6][2]={{29,30},{20,19},{22,21},{24,23},{26,25},{28,27}};
    for(unsigned i=0;i<6;i++) {
        uint64_t pc=b+0x89a70+i*4;f->pc=pc;
        int rc=pair(s,f,pc,f->sp+0xa0-i*16,registers[i][0],registers[i][1]);
        if(rc){*stop=pc;return rc;}
    }
    f->sp+=0xb0;f->pc=b+0x89a8c;
    if(!s->authenticate){*stop=f->pc;return 1;}
    uint64_t target;
    int rc=s->authenticate(s->context,f->pc,f->x[30],f->sp,&target);
    if(rc){*stop=f->pc;return rc;}
    f->pc=target;
    if(target!=b+0x74f90){*stop=target;return 1;}
    f->x[30]=b+0x74f94; /* Actual74f90 BL6b7ac. */
    f->pc=b+0x6b7ac;
    /* Four original MOVK instructions overwrite every halfword of x0. */
    f->x[0]&=UINT64_C(0x0000ffffffffffff);f->pc+=4;
    f->x[0]&=UINT64_C(0xffff0000ffffffff);f->pc+=4;
    f->x[0]&=UINT64_C(0xffffffff0000ffff);f->pc+=4;
    f->x[0]=(f->x[0]&UINT64_C(0xffffffffffff0000))|1;f->pc+=4;
    *stop=f->pc;return 1; /* Exact6b7bc GXF write needs its real service. */
}
