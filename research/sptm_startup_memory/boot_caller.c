/* Readable main-caller input producers, separated at real upstream ABI
 *boundaries. This does not bridge the intervening region-validation/descriptor
 *collection code using invented loader properties. The word map retains it. */
#include "boot_caller.h"
#include <string.h>
struct caller {const struct boot_caller_services *s;struct boot_caller_result *o;uint64_t b;};
#define TRY(operation) do{int rc_=(operation);if(rc_)return rc_;}while(0)
static int fault(struct caller *a,int status){if(status)a->o->stop_pc=0;return status;}
static int rd(struct caller *a,uint64_t address,unsigned n,uint64_t *out) {
    uint8_t bytes[8];int rc=a->s->read(a->s->context,address,bytes,n);
    if(rc)return fault(a,rc);
    *out=0;for(unsigned i=0;i<n;i++)*out|=(uint64_t)bytes[i]<<(i*8);return 0;
}
static int wr(struct caller *a,uint64_t address,unsigned n,uint64_t value) {
    uint8_t bytes[8];for(unsigned i=0;i<n;i++)bytes[i]=(uint8_t)(value>>(i*8));
    return fault(a,a->s->write(a->s->context,address,bytes,n));
}
static int zero(struct caller *a,uint64_t address,uint64_t n) {
    uint8_t bytes[0x4000]={0};
    while(n){uint64_t k=n<sizeof bytes?n:sizeof bytes;
        TRY(fault(a,a->s->write(a->s->context,address,bytes,k)));address+=k;n-=k;}
    return 0;
}
static int diagnostic(struct caller *a,uint64_t entry,uint64_t format,uint64_t property,uint64_t detail) {
    a->o->stop_pc=a->b+0x947d4;a->o->diagnostic_pc=a->b+entry;
    a->o->format=a->b+format;a->o->property=property;a->o->detail=detail;return 1;
}
static int find(struct caller *a,uint64_t pc,uint64_t path,int32_t *status,uint64_t *node) {
    uint64_t wrapper;TRY(rd(a,a->b+0x589a0,8,&wrapper));
    if(!a->s->find){a->o->stop_pc=a->b+pc;return 1;}
    return fault(a,a->s->find(a->s->context,a->b+pc,wrapper,path,status,node));
}
static int query(struct caller *a,uint64_t pc,uint64_t node,uint64_t name,struct loader_property *p) {
    uint64_t wrapper,dt,size;
    TRY(rd(a,a->b+0x589a0,8,&wrapper));TRY(rd(a,wrapper,8,&dt));TRY(rd(a,wrapper+8,8,&size));
    if(!a->s->query){a->o->stop_pc=a->b+pc;return 1;}
    return fault(a,a->s->query(a->s->context,a->b+pc,node,name,dt,size,p));
}
static int required(struct caller *a,uint64_t caller,uint64_t name,struct loader_property *p) {
    a->o->call_pc=a->b+caller;uint64_t node;TRY(rd(a,a->b+0x586f8,8,&node));
    if(!node)return diagnostic(a,0x94a84,0x6b1e,0,0);
    TRY(query(a,0x728a0,node,name,p));
    if(p->status!=1)return diagnostic(a,0x94a44,0x6b34,name,(uint32_t)p->status);
    if(p->size!=16)return diagnostic(a,0x94a84,0x8146,name,p->size);
    return 0;
}
/*Complete751f0 helper: consume /chosen property, copy it, then erase its
 *actual DT payload. A callback failure stops before any later publication. */
static int consume_seed(struct caller *a,uint64_t name,uint64_t destination,uint64_t capacity,uint64_t *size) {
    int32_t status;uint64_t node;struct loader_property p;
    TRY(find(a,0x75230,a->b+0xe14f,&status,&node));
    if(status!=1)return diagnostic(a,0x94a84,0x6c2f,0,0);
    TRY(query(a,0x7525c,node,name,&p));
    if(p.status!=1)return diagnostic(a,0x94a84,0x6c67,name,0);
    if(!p.address||!p.size||p.size>capacity)return diagnostic(a,0x94a84,0x6c87,p.address,p.size);
    uint8_t bytes[128];
    TRY(fault(a,a->s->read(a->s->context,p.address,bytes,p.size)));
    TRY(fault(a,a->s->write(a->s->context,destination,bytes,p.size)));
    TRY(zero(a,p.address,p.size));*size=p.size;return 0;
}
int sptm_boot_caller_resources(const struct boot_caller_services *s,uint64_t b,struct boot_caller_result *out) {
    struct caller a={s,out,b};memset(out,0,sizeof *out);uint64_t value,size,node;int32_t status;
    TRY(rd(&a,b+0xfb70,8,&value));TRY(wr(&a,b+0xa5084,8,value));
    TRY(consume_seed(&a,b+0x6920,b+0xa508c,64,&size));TRY(wr(&a,b+0xa50d0,8,size+8));
    TRY(consume_seed(&a,b+0x692c,b+0x581a0,128,&size));
    if(size!=128)return diagnostic(&a,0x94a84,0x6938,0,0);
    TRY(find(&a,0x73710,b+0x6cb7,&status,&node));
    if(status==1) {
        struct loader_property p;TRY(query(&a,0x73740,node,b+0x6cc4,&p));
        if(p.status==1) {
            if(p.size!=4)return diagnostic(&a,0x94a44,0x6ccc,b+0x6cc4,p.size);
            TRY(wr(&a,b+0xa51b0,1,p.address!=0));
            if(p.address){TRY(wr(&a,b+0x58221,1,7));TRY(wr(&a,b+0x58222,1,13));}
        }else TRY(wr(&a,b+0xa51b0,1,0));
    }else TRY(wr(&a,b+0xa51b0,1,0));
    struct loader_property p;uint64_t physical,base,length,virt,phys,span,start,end;
    TRY(required(&a,0x73888,b+0x677f,&p));TRY(rd(&a,p.address,8,&physical));
    TRY(required(&a,0x73898,b+0x677f,&p));
    TRY(rd(&a,p.address,8,&base));TRY(rd(&a,p.address+8,8,&length));span=base-physical+length;
    if(!(span>>14))return diagnostic(&a,0x94a84,0x6d1b,0,span);
    TRY(rd(&a,b+0x58260,8,&virt));TRY(rd(&a,b+0x58268,8,&phys));
    start=physical-phys+virt;end=start+span;
    TRY(wr(&a,b+0x59250,8,start+0x4000));TRY(wr(&a,b+0x59218,8,end));
    if(start&0x3fff)return diagnostic(&a,0x94a84,0x6d73,0,0);
    if(end&0x3fff)return diagnostic(&a,0x94a84,0x6da6,0,0);
    TRY(zero(&a,start,span));TRY(wr(&a,b+0x5b820,8,start));
    TRY(wr(&a,b+0x594e8,8,start+8));TRY(wr(&a,b+0x59af0,8,start+16));
    out->stop_pc=b+0x73914;return 0;
}
static int descriptor(struct caller *a,uint64_t name,uint32_t kind,uint64_t physical,uint32_t pages) {
    uint64_t flags,count;TRY(rd(a,a->b+0xa53f8,8,&flags));
    if(flags&128)return diagnostic(a,0x94a44,0xcbf5,a->b+0xcc20,128);
    if(!pages)return diagnostic(a,0x94a84,0xcf9d,0,0);
    TRY(rd(a,a->b+0xa5410,4,&count));
    if(count>=40)return diagnostic(a,0x94a84,0xd012,0,0);
    TRY(wr(a,a->b+0xa5410,4,count+1));uint64_t row=a->b+0xa5418+count*40;
    TRY(wr(a,row,8,name));TRY(wr(a,row+8,1,kind));TRY(wr(a,row+16,8,physical));
    TRY(wr(a,row+32,4,pages));return wr(a,row+36,1,0);
}
int sptm_boot_caller_layout_call(const struct boot_caller_services *s,uint64_t b,struct boot_caller_result *out) {
    struct caller a={s,out,b};memset(out,0,sizeof *out);uint64_t size,first,physical,virt,flags;
    /*BootArgs+20 topOfKernelData is the sole early firstAvail numeric input.
     *No alignment or relocation adjustment is applied by74f04..74f0c. */
    TRY(rd(&a,b+0x58270,8,&size));TRY(rd(&a,b+0x58278,8,&first));
    TRY(wr(&a,b+0xa51a8,8,first));TRY(rd(&a,b+0x58268,8,&physical));
    uint32_t pages=(uint32_t)((size-first+physical+0x3fff)>>14);
    TRY(descriptor(&a,b+0x6a60,0,first,pages));
    struct loader_property p;uint64_t txm;
    TRY(required(&a,0x74f48,b+0x66fe,&p));TRY(rd(&a,p.address,8,&txm));
    TRY(rd(&a,b+0x58268,8,&physical));pages=(uint32_t)((txm-physical+0x3fff)>>14);
    TRY(descriptor(&a,b+0x6a6a,11,physical,pages));
    TRY(rd(&a,b+0xa53f8,8,&flags));TRY(wr(&a,b+0xa53f8,8,flags|8));
    if(flags&8)return diagnostic(&a,0x94a84,0xcb43,b+0xcb91,8);
    TRY(rd(&a,b+0x58260,8,&virt));TRY(rd(&a,b+0x58268,8,&physical));
    TRY(rd(&a,b+0xa51a8,8,&first));TRY(rd(&a,b+0x58270,8,&size));
    out->arguments[0]=virt;out->arguments[1]=physical;out->arguments[2]=first;out->arguments[3]=size;
    out->call_pc=b+0x74f8c;out->stop_pc=b+0x88770;return 0;
}
