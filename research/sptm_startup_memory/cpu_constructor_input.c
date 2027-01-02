#include "cpu_constructor_input.h"
#include <string.h>
struct impl {const struct cpu_input_services *s;uint64_t b;struct cpu_input_result *o;};
static int rd(struct impl *a,uint64_t p,unsigned n,uint64_t *value) {
    uint8_t q[8]={0};int rc=a->s->read(a->s->context,p,q,n);if(rc)return rc;
    *value=0;for(unsigned i=0;i<n;i++)*value|=(uint64_t)q[i]<<(i*8);return 0;
}
static int wr(struct impl *a,uint64_t p,unsigned n,uint64_t value) {
    uint8_t q[8];for(unsigned i=0;i<n;i++)q[i]=(uint8_t)(value>>(i*8));
    return a->s->write(a->s->context,p,q,n);
}
static int pa_va(struct impl *a,uint64_t physical,uint64_t *virtual) {
    uint64_t flags,n,p,pages,v;int rc;
    if((rc=rd(a,a->b+0xa53f8,8,&flags)))return rc;
    if(!(flags&0x100)) {
        if((rc=rd(a,a->b+0x5bb40,8,&p))||(rc=rd(a,a->b+0x59220,8,&v)))return rc;
        *virtual=physical-p+v;return 0;
    }
    if((rc=rd(a,a->b+0xa5a58,4,&n)))return rc;
    for(uint64_t i=0;i<n;i++) {
        uint64_t row=a->b+0xa5a60+i*24;
        if((rc=rd(a,row,8,&p)))return rc;
        if(physical<p)continue;
        if((rc=rd(a,row+16,4,&pages)))return rc;
        if(physical>=p+(pages<<14))continue;
        if((rc=rd(a,row+8,8,&v)))return rc;
        *virtual=physical-p+v;return 0;
    }
    a->o->stop_pc=a->b+0x8d558;return 1;
}
#define R(p,n,v) do {rc=rd(&a,(p),(n),&(v));if(rc)return rc;}while(0)
#define W(p,n,v) do {rc=wr(&a,(p),(n),(v));if(rc)return rc;}while(0)
int sptm_cpu_constructor_input(const struct cpu_input_services *s,uint64_t b,
    uint32_t index,struct cpu_input_result *o) {
    struct impl a={s,b,o};uint64_t value,physical,virtual;int rc;
    memset(o,0,sizeof *o);
    if(index>=10){o->stop_pc=b+0x89e84;return 1;}
    uint64_t cpu=b+0x9c030+(uint64_t)index*0xe40;o->cpu=cpu;
    R(cpu+1,1,value);if(value){o->stop_pc=b+0x89ea4;return 1;}
    W(cpu+0x410,1,0);W(cpu+0x438,1,0);
    R(b+0x59268,8,physical);physical+=(uint64_t)index<<14;
    rc=pa_va(&a,physical,&virtual);if(rc)return rc;
    W(cpu+0xe38,8,virtual);o->per_cpu_va=virtual;
    W(cpu+0xe02,1,255);
    uint8_t constant[16];rc=s->read(s->context,b+0xfb50,constant,16);if(rc)return rc;
    value=0;for(unsigned i=0;i<8;i++)value|=(uint64_t)constant[i+8]<<(8*i);
    W(cpu+0xe30,8,value);
    value=0;for(unsigned i=0;i<8;i++)value|=(uint64_t)constant[i]<<(8*i);
    W(cpu+0xe28,8,value);W(cpu+0xe20,8,14);W(cpu+0xe00,2,0);
    o->stop_pc=b+0x89e4c;return 1;
}
int sptm_cpu_constructor_consume(const struct cpu_input_services *s,uint64_t b,
    uint64_t selected_cpu,struct cpu_input_result *o) {
    struct impl a={s,b,o};uint64_t value,second,physical,virtual;int rc;
    memset(o,0,sizeof *o);o->cpu=selected_cpu;
    R(selected_cpu+0xe38,8,value);o->per_cpu_va=value;
    R(b+0x59228,8,second);W(b+0xa5018,8,value);W(b+0xa5020,8,second);
    R(b+0xa5408,8,value);R(b+0xa51a8,8,second);
    W(b+0xa5028,8,value+0x960000);W(b+0xa5030,8,second);W(b+0xa5078,8,b+0x65000);
    R(b+0x58268,8,physical);rc=pa_va(&a,physical,&virtual);if(rc)return rc;
    W(b+0xa5038,8,virtual);
    o->property=b+0x66fe;struct cpu_input_property property={0};
    if(!s->query){o->stop_pc=b+0x75efc;return 1;}
    rc=s->query(s->context,b+0x75efc,o->property,&property);if(rc)return rc;
    if(property.status!=1) {
        o->stop_pc=b+0x947d4;o->diagnostic_pc=b+0x94a44;
        o->detail=(uint32_t)property.status;return 1;
    }
    /* A successful loader property is a new ABI input outside this prefix. */
    o->stop_pc=b+0x75f00;return 1;
}
#undef R
#undef W
