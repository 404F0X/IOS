#include "mapped_view.h"
#include <string.h>
#define TRY(op) do{int rc_=(op);if(rc_)return rc_;}while(0)

static int boundary(struct mapped_view *m,uint64_t off){m->stop_pc=m->base+off;return 1;}
static int scalar(const uint8_t *p,uint64_t n,uint64_t *v) {
    *v=0;for(uint64_t i=0;i<n;i++)*v|=(uint64_t)p[i]<<(8*i);return 0;
}
static int image_read(struct mapped_view *m,uint64_t off,unsigned n,uint64_t *v) {
    if(off>m->physical_size||n>m->physical_size-off)return -1;
    return scalar(m->physical+off,n,v);
}
static int resolve(struct mapped_view *m,uint64_t address,uint64_t n,uint8_t **p) {
    uint64_t count;TRY(image_read(m,0xa5a58,4,&count));
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=0xa5a60+i*24,pa,va,pages,off;
        TRY(image_read(m,row,8,&pa));TRY(image_read(m,row+8,8,&va));
        TRY(image_read(m,row+16,4,&pages));
        if(address<va)continue;
        off=address-va;
        if(off>(pages<<14)||n>(pages<<14)-off)continue;
        if(pa<m->physical_base)return -1;
        off+=pa-m->physical_base;
        if(off>m->physical_size||n>m->physical_size-off)return -1;
        *p=m->physical+off;return 0;
    }
    if(address>=m->lab_stack_base) {
        uint64_t off=address-m->lab_stack_base;
        if(off<=m->lab_stack_size&&n<=m->lab_stack_size-off){*p=m->lab_stack+off;return 0;}
    }
    return -1;
}
static int read_mem(void *ctx,uint64_t address,void *dst,uint64_t n) {
    uint8_t *p;TRY(resolve(ctx,address,n,&p));memcpy(dst,p,n);return 0;
}
static int write_mem(void *ctx,uint64_t address,const void *src,uint64_t n) {
    uint8_t *p;TRY(resolve(ctx,address,n,&p));memcpy(p,src,n);return 0;
}
static int rd(struct mapped_view *m,uint64_t address,unsigned n,uint64_t *v) {
    uint8_t *p;TRY(resolve(m,address,n,&p));return scalar(p,n,v);
}
static int wr(struct mapped_view *m,uint64_t address,unsigned n,uint64_t v) {
    uint8_t bytes[8];for(unsigned i=0;i<n;i++)bytes[i]=(uint8_t)(v>>(8*i));
    return write_mem(m,address,bytes,n);
}
static int pa_to_va(struct mapped_view *m,uint64_t pa,uint64_t *va) {
    uint64_t flags,count;TRY(rd(m,m->base+0xa53f8,8,&flags));
    if(!(flags&0x100)) {
        uint64_t phys,virt;TRY(rd(m,m->base+0x5bb40,8,&phys));
        TRY(rd(m,m->base+0x59220,8,&virt));*va=pa-phys+virt;return 0;
    }
    TRY(rd(m,m->base+0xa5a58,4,&count));
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=m->base+0xa5a60+i*24,p,v,n;
        TRY(rd(m,row,8,&p));if(pa<p)continue;
        TRY(rd(m,row+16,4,&n));if(pa>=p+(n<<14))continue;
        TRY(rd(m,row+8,8,&v));*va=pa-p+v;return 0;
    }
    return boundary(m,0x8d558);
}
static int va_to_pa(struct mapped_view *m,uint64_t va,uint64_t *pa) {
    uint64_t count;TRY(rd(m,m->base+0xa5a58,4,&count));
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=m->base+0xa5a60+i*24,p,v,n;
        TRY(rd(m,row+8,8,&v));if(va<v)continue;
        TRY(rd(m,row+16,4,&n));if(va>=v+(n<<14))continue;
        TRY(rd(m,row,8,&p));*pa=va-v+p;return 0;
    }
    return boundary(m,0x86694);
}
static int leaf_slot(struct mapped_view *m,uint64_t va,uint64_t *slot) {
    uint64_t table;TRY(rd(m,m->base+0x5bb30,8,&table));TRY(pa_to_va(m,table,&table));
    for(unsigned level=1;level<=3;level++) {
        uint64_t geometry=m->base+0xfc80+level*0x38,shift,mask,pte;
        TRY(rd(m,geometry+16,8,&shift));TRY(rd(m,geometry+24,8,&mask));
        *slot=table+(uint64_t)(uint32_t)((va&mask)>>(shift&63))*8;
        TRY(rd(m,*slot,8,&pte));if(level==3)return 0;
        if((pte&3)!=3){*slot=0;return 0;}
        TRY(pa_to_va(m,pte&UINT64_C(0xfffffffff000),&table));
    }
    return -1;
}
static int maintain(struct mapped_view *m) {
    /* The explicit stateless component fills no TLB entries. A complete cold
     * inventory makes invalidation empty while retaining the target barriers. */
    if(!m->complete_cold_cache)return boundary(m,0x86ee0);
    m->maintenance_operations++;return 0;
}
static int service(void *ctx,uint64_t pc,uint64_t va,uint64_t arg,uint64_t *result) {
    struct mapped_view *m=ctx;uint64_t b=m->base,flags;
    if(pc!=b+0x8789c&&pc!=b+0x877a8){m->stop_pc=pc;return 1;}
    TRY(rd(m,b+0xa53f8,8,&flags));
    if(!(flags&0x100)||(flags&(1u<<17)))return boundary(m,0x947d4);
    uint64_t pages=pc==b+0x8789c?(uint32_t)arg:1;
    for(uint64_t i=0;i<pages;i++) {
        uint64_t slot,pte;TRY(leaf_slot(m,va+(i<<14),&slot));
        if(!slot)return boundary(m,0x947d4);
        TRY(rd(m,slot,8,&pte));if((pte&3)!=3)return boundary(m,0x947d4);
        if(pc==b+0x8789c) {
            uint64_t table_pa,metadata,phys,old;
            TRY(wr(m,slot,8,0));TRY(va_to_pa(m,slot,&table_pa));
            TRY(rd(m,b+0x594e0,8,&metadata));TRY(rd(m,b+0x5bb40,8,&phys));
            uint64_t ref=metadata+(((table_pa-phys)>>14)<<4)+8;
            TRY(rd(m,ref,2,&old));TRY(wr(m,ref,2,(old-1)&0xffff));
            if(!old)return boundary(m,0x947d4);
        } else {
            if((uint32_t)arg>=16)return boundary(m,0x947d4);
            uint64_t attributes=((arg<<4)&0xc0)|((arg&3)<<53);
            TRY(wr(m,slot,8,(pte&UINT64_C(0xff9fffffffffff23))|attributes));
        }
    }
    TRY(maintain(m));*result=0;return 0;
}
int sptm_mapped_publish(struct mapped_view *m,uint64_t sparse_physical) {
    uint64_t dense,va;TRY(rd(m,m->base+0x59258,8,&dense));
    TRY(pa_to_va(m,dense,&va));TRY(wr(m,m->base+0x594e0,8,va));
    TRY(pa_to_va(m,sparse_physical,&va));TRY(wr(m,m->base+0x594d0,8,va));
    m->stop_pc=m->base+0x8948c;return 0;
}
static int allocate(struct mapped_view *m,uint32_t kind,uint64_t *pa) {
    struct alloc_services s={m,read_mem,write_mem,service};struct alloc_result out={0,0};
    m->allocations++;int rc=sptm_boot_allocate(&s,m->base,kind,1,2,&out);
    if(rc){if(!m->stop_pc)m->stop_pc=out.stop_pc;return rc;}
    *pa=out.physical;return 0;
}
int sptm_mapped_cpu_stacks(struct mapped_view *m,uint64_t cpu_base,uint32_t index) {
    uint64_t pa,va,b=m->base;m->stop_pc=0;
    for(uint64_t i=index;i<10;i++) {
        uint64_t cpu=cpu_base+i*0xe40;
        TRY(allocate(m,1,&pa));TRY(allocate(m,2,&pa));TRY(pa_to_va(m,pa,&va));
        TRY(wr(m,cpu+0x420,8,va+0x4000));
        if(!i)TRY(wr(m,b+0x59278,8,va));
        TRY(allocate(m,1,&pa));TRY(allocate(m,2,&pa));TRY(pa_to_va(m,pa,&va));
        TRY(wr(m,cpu+0x428,8,va+0x4000));
        TRY(allocate(m,1,&pa));TRY(allocate(m,34,&pa));TRY(pa_to_va(m,pa,&va));
        TRY(wr(m,cpu+0x430,8,va));TRY(wr(m,b+0x59280+i*8,8,cpu+0x438));
    }
    TRY(allocate(m,1,&pa));TRY(allocate(m,2,&pa));TRY(pa_to_va(m,pa,&va));
    TRY(wr(m,b+0xa4eb0,8,va+0x4000));
    TRY(allocate(m,1,&pa));TRY(allocate(m,2,&pa));TRY(pa_to_va(m,pa,&va));
    TRY(wr(m,b+0xa4eb8,8,va+0x4000));
    TRY(allocate(m,1,&pa));TRY(rd(m,b+0xa4eb8,8,&va));TRY(wr(m,b+0x592d0,8,va+0x4000));
    uint64_t old;TRY(rd(m,b+0xa53f8,8,&old));TRY(wr(m,b+0xa53f8,8,old|0x200));
    return boundary(m,(old&0x200)?0x947d4:0x89a8c);
}
