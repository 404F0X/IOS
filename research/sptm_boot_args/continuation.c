/* Source-readable field body of target75e14..7615c. The established readable
 * 76024..760ec metadata implementation is shared, not copied or re-tested. */
#include "continuation.h"
#include "../sptm_startup_memory/shared_export.h"

struct args {const struct sptm_args_services *s;uint64_t b;struct sptm_args_result *o;};
#define TRY(expression) do {int rc_=(expression);if(rc_)return rc_;}while(0)
static int read_value(struct args *a,uint64_t p,unsigned n,uint64_t *v,uint64_t pc) {
    uint8_t q[8];int rc=a->s->read(a->s->context,p,q,n);
    if(rc){a->o->stop_pc=a->b+pc;return rc;}
    *v=0;for(unsigned i=0;i<n;i++)*v|=(uint64_t)q[i]<<(8*i);
    return 0;
}
static int field(struct args *a,uint64_t off,unsigned n,uint64_t v,uint64_t pc) {
    uint8_t q[8];for(unsigned i=0;i<n;i++)q[i]=(uint8_t)(v>>(8*i));
    int rc=a->s->write(a->s->context,a->o->object+off,q,n);
    if(rc)a->o->stop_pc=a->b+pc;
    return rc;
}
static int property(struct args *a,uint64_t name,uint64_t *p) {
    struct sptm_args_property q;int rc=a->s->property(a->s->context,a->b+name,&q);
    if(rc)return rc;
    if(q.status!=1){a->o->stop_pc=a->b+0x728ec;return 1;}
    if(q.size!=16){a->o->stop_pc=a->b+0x72908;return 1;}
    *p=q.address;return 0;
}
static int translate(struct args *a,uint64_t pa,uint64_t site,uint64_t *va) {
    uint64_t f,base,first,count;
    TRY(read_value(a,a->b+0xa53f8,8,&f,site));
    if(!(f&0x100)) {
        TRY(read_value(a,a->b+0x5bb40,8,&first,site));
        TRY(read_value(a,a->b+0x59220,8,&base,site));
        *va=pa-first+base;return 0;
    }
    TRY(read_value(a,a->b+0xa5a58,4,&count,site));
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=a->b+0xa5a60+i*24,pages;
        TRY(read_value(a,row,8,&first,site));
        if(pa<first)continue;
        TRY(read_value(a,row+16,4,&pages,site));
        if(pa>=first+(pages<<14))continue;
        TRY(read_value(a,row+8,8,&base,site));
        *va=pa-first+base;return 0;
    }
    a->o->stop_pc=a->b+site;a->o->physical=pa;return 1;
}
int sptm_args_constructor_fields(const struct sptm_args_services *s,uint64_t b,
                                uint64_t cpu,struct sptm_args_result *out) {
    struct args a={s,b,out};uint64_t x,y,p;
    *out=(struct sptm_args_result){.object=b+0xa5018};
#define R(off,n,v,pc) TRY(read_value(&a,b+(off),(n),&(v),(pc)))
#define W(off,n,v,pc) TRY(field(&a,(off),(n),(v),(pc)))
    TRY(read_value(&a,cpu+0xe38,8,&x,0x75e3c));R(0x59228,8,y,0x75e4c);
    W(0,8,x,0x75e50);W(8,8,y,0x75e50);
    R(0xa5408,8,x,0x75e58);x+=0x960000;R(0xa51a8,8,y,0x75e64);
    W(0x10,8,x,0x75e68);W(0x18,8,y,0x75e68);W(0x60,8,b+0x65000,0x75e74);
    R(0x58268,8,x,0x75e7c);TRY(translate(&a,x,0x75ee0,&x));W(0x20,8,x,0x75eec);
    TRY(property(&a,0x66fe,&p));TRY(read_value(&a,p,8,&x,0x75f00));
    R(0x58268,8,y,0x75f04);x=(x-y+0x3fff)&~UINT64_C(0x3fff);
    W(0x28,8,x,0x75f20);W(0x30,8,b+0x592d8,0x75f20);W(0x38,4,10,0x75f28);
    R(0x59278,8,x,0x75f30);R(0x592d0,8,y,0x75f38);
    W(0x40,8,x,0x75f3c);W(0x48,8,y,0x75f3c);
    TRY(property(&a,0x66f4,&p));TRY(read_value(&a,p,8,&x,0x75f50));
    TRY(translate(&a,x,0x75fa4,&x));W(0x50,8,x,0x75fac);
    TRY(property(&a,0x69ab,&p));TRY(read_value(&a,p,8,&x,0x75fc0));
    TRY(translate(&a,x,0x76014,&x));W(0x58,8,x,0x76020);
    struct sptm_export_services shared={s->context,s->read,s->write};
    struct sptm_export_result exported;
    int rc=sptm_shared_export(&shared,b,&exported);
    if(rc){out->stop_pc=exported.fault_pc;return rc;}
    out->stop_pc=b+0x760f0;
    if(!s->counter)return 1;
    rc=s->counter(s->context,&x);if(rc)return rc;
    W(0x180,8,x,0x760f4);out->stop_pc=b+0x760f8;out->complete=1;return 0;
#undef R
#undef W
}
