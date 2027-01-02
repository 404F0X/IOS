/* Actual89710 ->87334 ->8789c ->87100 path.  The page zero and metadata
 * publication precede unmap validation, so a panic preserves both. */
#include "cpu_stack.h"
#include <string.h>

struct state {
    const struct alloc_services *source;
    struct cpu_stack_result *out;
    uint64_t b, stop;
};
static int rd(struct state *s,uint64_t p,unsigned n,uint64_t *v) {
    uint8_t bytes[8]={0};
    int rc=s->source->read(s->source->context,p,bytes,n);
    if(rc)return rc;
    *v=0;for(unsigned i=0;i<n;i++)*v|=(uint64_t)bytes[i]<<(i*8);
    return 0;
}
static int read_forward(void *ctx,uint64_t p,void *v,uint64_t n) {
    struct state *s=ctx;return s->source->read(s->source->context,p,v,n);
}
static int write_forward(void *ctx,uint64_t p,const void *v,uint64_t n) {
    struct state *s=ctx;return s->source->write(s->source->context,p,v,n);
}
static int boundary(struct state *s,uint64_t off) {
    s->stop=s->b+off;return 1;
}
static int pa_to_va(struct state *s,uint64_t pa,uint64_t *va) {
    uint64_t flags,count,base,virtual;
    int rc=rd(s,s->b+0xa53f8,8,&flags);if(rc)return rc;
    if(!(flags&0x100)) {
        if((rc=rd(s,s->b+0x5bb40,8,&base)) ||
           (rc=rd(s,s->b+0x59220,8,&virtual)))return rc;
        *va=pa-base+virtual;return 0;
    }
    if((rc=rd(s,s->b+0xa5a58,4,&count)))return rc;
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=s->b+0xa5a60+i*24,physical,pages;
        if((rc=rd(s,row,8,&physical)))return rc;
        if(pa<physical)continue;
        if((rc=rd(s,row+16,4,&pages)))return rc;
        if(pa>=physical+(pages<<14))continue;
        if((rc=rd(s,row+8,8,&virtual)))return rc;
        *va=pa-physical+virtual;return 0;
    }
    return boundary(s,0x8d558);
}
/*87100 returns the level3 slot even when its descriptor is invalid. */
static int leaf_slot(struct state *s,uint64_t va,uint64_t *slot) {
    uint64_t flags,table;
    int rc=rd(s,s->b+0xa53f8,8,&flags);if(rc)return rc;
    if(flags&(1u<<17))return boundary(s,0x87280);
    if((rc=rd(s,s->b+0x5bb30,8,&table)))return rc;
    if((rc=pa_to_va(s,table,&table)))return rc;
    for(unsigned level=1;level<=3;level++) {
        uint64_t geometry=s->b+0xfc80+level*0x38,shift,mask,pte;
        if((rc=rd(s,geometry+16,8,&shift)) ||
           (rc=rd(s,geometry+24,8,&mask)))return rc;
        *slot=table+(uint64_t)(uint32_t)((va&mask)>>(shift&63))*8;
        if((rc=rd(s,*slot,8,&pte)))return rc;
        s->out->lookup_levels=level;
        if(level==3)return 0;
        if((pte&3)!=3){*slot=0;return 0;}
        table=pte&UINT64_C(0xfffffffff000);
        if((rc=pa_to_va(s,table,&table)))return rc;
    }
    return -1;
}
static int unmap_prefix(struct state *s,uint64_t va,uint64_t pages) {
    uint64_t flags,slot,pte;
    int rc=rd(s,s->b+0xa53f8,8,&flags);if(rc)return rc;
    if(!(flags&0x100))return boundary(s,0x87a08);
    if(flags&(1u<<17))return boundary(s,0x87a24);
    if(!(uint32_t)pages)return boundary(s,0x8794c);
    s->out->page=va;
    if((rc=leaf_slot(s,va,&slot)))return rc;
    s->out->pte_slot=slot;
    if(!slot) {
        s->out->diagnostic=1;s->out->diagnostic_format=s->b+0xce3f;
        s->out->diagnostic_call=s->b+0x879c8;
        return boundary(s,0x947d4);
    }
    if((rc=rd(s,slot,8,&pte)))return rc;
    s->out->pte=pte;
    if((pte&3)!=3) {
        s->out->diagnostic=2;s->out->diagnostic_format=s->b+0xcec9;
        s->out->diagnostic_call=s->b+0x879e4;
        return boundary(s,0x947d4);
    }
    return boundary(s,0x87908);
}
static int call(void *ctx,uint64_t pc,uint64_t x0,uint64_t x1,uint64_t *result) {
    struct state *s=ctx;
    if(pc==s->b+0x8789c)return unmap_prefix(s,x0,x1);
    if(!s->source->service){s->stop=pc;return 1;}
    int rc=s->source->service(s->source->context,pc,x0,x1,result);
    if(rc)s->stop=pc;
    return rc;
}
int sptm_cpu_stack_allocate(const struct alloc_services *source,uint64_t b,
    uint32_t kind,uint32_t pages,uint32_t pool,struct cpu_stack_result *out) {
    memset(out,0,sizeof *out);
    struct state s={source,out,b,0};
    struct alloc_services services={&s,read_forward,write_forward,call};
    int rc=sptm_boot_allocate(&services,b,kind,pages,pool,&out->allocation);
    if(s.stop)out->allocation.stop_pc=s.stop;
    return rc;
}
