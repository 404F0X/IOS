/* Readable88770 layout/metadata/root initialization through88f14.
 * This is the entire contiguous producer prefix, including its group-layout
 * branches. The mapping function below covers88f14..890a4 and its actual
 *pre-MMU87de4/8810c callees. The word executor retains all later88770 words.
 */
#include "boot_layout.h"
#include <setjmp.h>
#include <string.h>

/* Every memory callback, including allocator and bulk-sort accesses, passes
 * through this call-local guard. A fault unwinds immediately to the public
 * entry: no fabricated read value, later callback or release can escape it.
 * The volatile status survives the setjmp/longjmp boundary by C's rules. */
struct callback_fault {
    const struct alloc_services *source;
    struct alloc_result *out;
    jmp_buf escape;
    volatile int status;
};
static void callback_failed(struct callback_fault *f,int status) {
    f->status=status;f->out->stop_pc=0;longjmp(f->escape,1);
}
static int checked_read(void *context,uint64_t address,void *value,uint64_t size) {
    struct callback_fault *f=context;
    int rc=f->source->read(f->source->context,address,value,size);
    if(rc)callback_failed(f,rc);
    return 0;
}
static int checked_write(void *context,uint64_t address,const void *value,uint64_t size) {
    struct callback_fault *f=context;
    int rc=f->source->write(f->source->context,address,value,size);
    if(rc)callback_failed(f,rc);
    return 0;
}
static int checked_service(void *context,uint64_t pc,uint64_t x0,uint64_t x1,uint64_t *out) {
    struct callback_fault *f=context;
    return f->source->service?f->source->service(f->source->context,pc,x0,x1,out):1;
}
struct layout {const struct alloc_services *s;uint64_t b;struct alloc_result *o;};
static uint64_t rd(struct layout *a,uint64_t p,unsigned n) {
    uint8_t q[8]={0};
    if(a->s->read(a->s->context,p,q,n))return 0;
    uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)q[i]<<(i*8);
    return v;
}
static void wr(struct layout *a,uint64_t p,unsigned n,uint64_t v) {
    uint8_t q[8];for(unsigned i=0;i<n;i++)q[i]=(uint8_t)(v>>(i*8));
    a->s->write(a->s->context,p,q,n);
}
static void zero(struct layout *a,uint64_t p,uint64_t n) {
    uint8_t q[0x4000]={0};
    while(n){uint64_t k=n<sizeof q?n:sizeof q;a->s->write(a->s->context,p,q,k);p+=k;n-=k;}
}
static uint64_t up32m(uint64_t p){return(p+0x1ffffff)&~UINT64_C(0x1ffffff);}
static int stop(struct layout *a,uint64_t pc){a->o->stop_pc=a->b+pc;return 1;}
static uint64_t linear(struct layout *a,uint64_t pa) {
    return pa-rd(a,a->b+0x5bb40,8)+rd(a,a->b+0x59220,8);
}
static int pa_va(struct layout *a,uint64_t pa,uint64_t *va) {
    if(!(rd(a,a->b+0xa53f8,8)&0x100)){*va=linear(a,pa);return 0;}
    uint32_t n=(uint32_t)rd(a,a->b+0xa5a58,4);
    for(uint32_t i=0;i<n;i++) {
        uint64_t row=a->b+0xa5a60+(uint64_t)i*24,p=rd(a,row,8);
        if(pa>=p&&pa<p+(rd(a,row+16,4)<<14)){*va=pa-p+rd(a,row+8,8);return 0;}
    }
    a->o->stop_pc=a->b+0x8d558;
    return a->s->service?a->s->service(a->s->context,a->o->stop_pc,pa,0,va):1;
}
static int va_pa(struct layout *a,uint64_t va,uint64_t *pa) {
    if(!(rd(a,a->b+0xa53f8,8)&0x100)){
        *pa=va-rd(a,a->b+0x59220,8)+rd(a,a->b+0x5bb40,8);return 0;
    }
    uint32_t n=(uint32_t)rd(a,a->b+0xa5a58,4);
    for(uint32_t i=0;i<n;i++) {
        uint64_t row=a->b+0xa5a60+(uint64_t)i*24,v=rd(a,row+8,8);
        if(va>=v&&va<v+(rd(a,row+16,4)<<14)){*pa=va-v+rd(a,row,8);return 0;}
    }
    a->o->stop_pc=a->b+0x86694;
    return a->s->service?a->s->service(a->s->context,a->o->stop_pc,va,0,pa):1;
}
static int release_flag(struct layout *a,uint64_t bit,uint64_t duplicate) {
    uint64_t f=rd(a,a->b+0xa53f8,8);wr(a,a->b+0xa53f8,8,f|bit);
    return(f&bit)?stop(a,duplicate):0;
}
static int layout_prefix(const struct alloc_services *s,uint64_t b,
    uint64_t virt,uint64_t phys,uint64_t first,uint64_t size,struct alloc_result *out) {
    struct layout a={s,b,out};out->physical=0;out->stop_pc=0;
    uint64_t flags=rd(&a,b+0xa53f8,8),pa,va;
    if((flags&3)!=3)return stop(&a,0x89ad0);
    if(flags&0x200)return stop(&a,0x89aec);
    if(virt&0x3fff)return stop(&a,0x89b08);
    if(phys&0x3fff)return stop(&a,0x89b20);
    if(first&0x3fff)return stop(&a,0x89b38);
    if(size&0x3fff)return stop(&a,0x89b50);
    if(size>>46)return stop(&a,0x89b68);
    wr(&a,b+0x59220,8,virt);wr(&a,b+0x5bb40,8,phys);
    wr(&a,b+0x5bb48,8,phys+size);wr(&a,b+0x593e0,4,size>>14);
    if(release_flag(&a,16,0x89b80))return 1;
    uint64_t cursor=rd(&a,b+0xa5428,8)-phys+virt;
    wr(&a,b+0xa5e20,8,cursor);wr(&a,b+0x59228,8,cursor);
    uint32_t count=(uint32_t)rd(&a,b+0xa5410,4);
    uint64_t group=rd(&a,b+0xa543c,1)&0x60,isolated=rd(&a,b+0xa5e28,8);
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=b+0xa5418+i*40,f=rd(&a,row+36,1);
        if(f&4)continue;
        uint64_t bytes=rd(&a,row+32,4)<<14,g=f&0x60;
        if(g) {
            if(g==0x60)return stop(&a,0x89aa0);
            uint64_t low=b+(g==0x40?0x59230:0x59238);
            uint64_t high=b+(g==0x40?0x59240:0x59248),p=rd(&a,row+16,8);
            if(p<rd(&a,low,8))wr(&a,low,8,p);
            if(p+bytes>rd(&a,high,8))wr(&a,high,8,p+bytes);
        }
        if(g!=group) {
            if(f&1) {
                if(!i)return stop(&a,0x89ab8);
                uint64_t prior=b+0xa5418+(i-1)*40;
                uint64_t end=rd(&a,prior+24,8)+(rd(&a,prior+32,4)<<14);
                cursor=up32m(end);uint64_t gap=cursor-end;
                for(uint64_t j=i;j;j--) {
                    uint64_t r=b+0xa5418+(j-1)*40;
                    if(!(rd(&a,r+40+36,1)&1))break;
                    wr(&a,r+24,8,rd(&a,r+24,8)+gap);
                }
            }
            cursor=up32m(cursor);wr(&a,b+0xa5e20,8,cursor);
        }
        if(f&8) {
            isolated=isolated?isolated+0x10000000:cursor;
            if(isolated<cursor)return stop(&a,0x889a8);
            wr(&a,b+0xa5e28,8,isolated);cursor=isolated;
        }
        wr(&a,row+24,8,cursor);cursor+=bytes;wr(&a,b+0xa5e20,8,cursor);group=g;
    }
    cursor=up32m(cursor);wr(&a,b+0xa5e20,8,cursor);
    if(release_flag(&a,32,0x89b88))return 1;
    wr(&a,b+0xa5408,8,cursor+0x2000000);wr(&a,b+0x594d8,8,cursor+0x2000000);
    wr(&a,b+0xa7e38,4,0);wr(&a,b+0x594c8,4,0);
    uint32_t pool2=(uint32_t)((first-phys)>>14);
    wr(&a,b+0x59204,4,0);wr(&a,b+0x59200,4,pool2);wr(&a,b+0x5920c,4,0);
    if(va_pa(&a,b+0x20000,&pa))return 1;
    wr(&a,b+0x59208,4,(pa-phys)>>14);wr(&a,b+0x59214,4,0);
    if(va_pa(&a,rd(&a,b+0x59250,8),&pa))return 1;
    wr(&a,b+0x59210,4,(pa-phys)>>14);
    if(pa_va(&a,first,&va))return 1;
    wr(&a,b+0x594e0,8,va);
    uint64_t bytes=(((size>>14)*16)+0x3fff)&~UINT64_C(0x3fff);
    uint32_t end=pool2+(uint32_t)(bytes>>14);
    wr(&a,b+0x59258,8,phys+((uint64_t)pool2<<14));
    wr(&a,b+0x59260,8,phys+((uint64_t)(end-1)<<14));
    wr(&a,b+0x59204,4,bytes>>14);
    if(pa_va(&a,phys+((uint64_t)pool2<<14),&va))return 1;
    zero(&a,va,bytes);
    uint64_t metadata=rd(&a,b+0x594e0,8);
    for(uint32_t i=0;i<count;i++) {
        uint64_t row=b+0xa5418+(uint64_t)i*40,p=rd(&a,row+16,8),n=rd(&a,row+32,4);
        for(uint64_t j=0;j<n;j++)wr(&a,metadata+(((p-phys)>>14)+j)*16+2,1,rd(&a,row+8,1));
    }
    for(uint64_t i=pool2;i<end;i++)wr(&a,metadata+i*16+2,1,2);
    uint64_t begin,limit;
    if(va_pa(&a,rd(&a,b+0x59250,8),&begin)||va_pa(&a,rd(&a,b+0x59218,8),&limit))return 1;
    for(uint64_t i=(uint32_t)((begin-phys)>>14);i<(uint32_t)((limit-phys)>>14);i++)
        if(rd(&a,metadata+i*16+2,1)!=2)return stop(&a,0x89a90);
    int rc=sptm_boot_allocate(s,b,2,1,0,out);if(rc)return rc;
    uint64_t record=out->physical;if(pa_va(&a,record,&va))return 1;
    wr(&a,b+0x594d0,8,va);if(release_flag(&a,64,0x89be4))return 1;
    rc=sptm_boot_allocate(s,b,8,1,0,out);if(rc)return rc;
    wr(&a,b+0x5bb30,8,out->physical);
    uint64_t rootindex=(out->physical-phys)>>14;
    wr(&a,metadata+rootindex*16+10,1,0);wr(&a,metadata+rootindex*16+9,1,2);
    rc=sptm_boot_allocate(s,b,2,1,0,out);if(rc)return rc;wr(&a,b+0x5bb38,8,out->physical);
    rc=sptm_boot_allocate(s,b,2,10,2,out);if(rc)return rc;
    wr(&a,b+0x59268,8,out->physical);wr(&a,b+0x59270,8,out->physical+0x24000);
    uint64_t free=b+0xa7e40;wr(&a,b+0xa5e30,8,free);
    for(uint64_t i=0;i<254;i++) {
        uint64_t node=free+i*32;zero(&a,node,32);wr(&a,node+8,8,node+32);wr(&a,node,1,255);
    }
    wr(&a,b+0xa9e08,8,0);
    zero(&a,b+0x9c030,0x8e80);
    out->physical=record;out->stop_pc=b+0x88f14;return 0;
}

static uint64_t metadata_of(struct layout *a,uint64_t physical) {
    uint64_t index=(physical-rd(a,a->b+0x5bb40,8))>>14;
    return rd(a,a->b+0x594e0,8)+(uint32_t)index*16;
}
static int increment_half(struct layout *a,uint64_t address,uint64_t limit,uint64_t pc) {
    uint64_t old=rd(a,address,2);wr(a,address,2,(old+1)&0xffff);
    return old>=limit?stop(a,pc):0;
}
static uint64_t geometry_index(struct layout *a,uint64_t va,unsigned level) {
    uint64_t row=a->b+0xfc80+level*56;
    return(uint32_t)((va&rd(a,row+24,8))>>(rd(a,row+16,8)&63));
}
/* Complete normal pre-MMU87de4. New table pages come from the original
 *87334 service, and both parent/child metadata halfwords are produced here. */
static int reserve_tables(struct layout *a,uint64_t va,uint32_t lower_pool,
                          uint32_t upper_pool,int protected_table) {
    uint64_t table=rd(a,a->b+0x5bb30,8),virtual;
    if(rd(a,a->b+0xa53f8,8)&0x100)return stop(a,0x87e50);
    if(pa_va(a,table,&virtual))return 1;
    for(unsigned level=1;level<3;level++) {
        uint64_t slot=virtual+geometry_index(a,va,level)*8,pte=rd(a,slot,8);
        if((pte&3)!=3) {
            if(rd(a,a->b+0xa53f8,8)&0x800)return stop(a,0x88080);
            uint32_t pool=level==2?lower_pool:upper_pool;
            int rc=sptm_boot_allocate(a->s,a->b,9,1,pool,a->o);if(rc)return rc;
            uint64_t child=a->o->physical;
            wr(a,metadata_of(a,child)+4,1,level+1);
            pte=child|3|(protected_table?UINT64_C(0x0800000000000000):0);
            wr(a,slot,8,pte);
            uint64_t slot_pa;
            if(va_pa(a,slot,&slot_pa))return 1;
            if(increment_half(a,metadata_of(a,slot_pa)+8,0x800,0x8809c)||
               increment_half(a,metadata_of(a,child)+6,0xfff5,0x880ac))return 1;
        }
        table=pte&UINT64_C(0xfffffffff000);
        if(pa_va(a,table,&virtual))return 1;
    }
    return 0;
}
/* Complete normal pre-MMU8810c, including actual metadata-derived attribute
 *selection for selector16, absent/occupied leaf diagnostics and refcounts. */
static int commit_leaves(struct layout *a,uint64_t va,uint64_t physical,uint32_t pages) {
    if(rd(a,a->b+0xa53f8,8)&0x20000)return stop(a,0x88280);
    for(uint32_t i=0;i<pages;i++,va+=0x4000,physical+=0x4000) {
        uint64_t table=rd(a,a->b+0x5bb30,8),virtual,slot=0,pte;
        for(unsigned level=1;level<=3;level++) {
            if(pa_va(a,table,&virtual))return 1;
            slot=virtual+geometry_index(a,va,level)*8;
            if(level==3)break;
            pte=rd(a,slot,8);
            if((pte&3)!=3)return stop(a,0x88230);
            table=pte&UINT64_C(0xfffffffff000);
        }
        if((rd(a,slot,8)&3)==3)return stop(a,0x88248);
        uint64_t kind=rd(a,metadata_of(a,physical)+2,1);
        uint64_t attribute=rd(a,a->b+0x5bb50+kind*56+7,1);
        pte=(physical&UINT64_C(0xfffffffff000))|((attribute&3)<<53)|
            ((attribute<<4)&0xc0)|0x603;
        wr(a,slot,8,pte);
        uint64_t slot_pa;if(va_pa(a,slot,&slot_pa))return 1;
        if(increment_half(a,metadata_of(a,slot_pa)+8,0x800,0x88260))return 1;
    }
    /* DMB/ISB are explicit same-domain operations in BootLayoutArch. This
     * data-only function has no asynchronous operations or fetch pipeline. */
    return 0;
}
static int build_regions(struct layout *a) {
    uint32_t count=(uint32_t)rd(a,a->b+0xa5410,4);
    if(!count)return stop(a,0x88738);
    uint64_t first=a->b+0xa5418,rows=a->b+0xa5a60;
    wr(a,rows,8,rd(a,first+16,8));wr(a,rows+8,8,rd(a,first+24,8));
    wr(a,rows+16,4,rd(a,first+32,4));
    uint32_t last=0;
    for(uint32_t i=1;i<count;i++) {
        uint64_t d=first+(uint64_t)i*40,n=rd(a,d+32,4);
        if(!n)continue;
        uint64_t row=rows+(uint64_t)last*24,old=rd(a,row+16,4);
        uint64_t physical=rd(a,d+16,8),virtual=rd(a,d+24,8);
        if(virtual==rd(a,row+8,8)+(old<<14)&&physical==rd(a,row,8)+(old<<14))
            wr(a,row+16,4,(uint32_t)(old+n));
        else {
            row=rows+(uint64_t)++last*24;
            wr(a,row,8,physical);wr(a,row+8,8,virtual);wr(a,row+16,4,n);
        }
    }
    wr(a,a->b+0xa5a58,4,last+1);
    /* Independent insertion sort uses88750's descending page-count relation.
     * Target execution instead signs/authenticates that comparator in qsort. */
    for(uint32_t i=1;i<=last;i++) {
        uint8_t item[24],previous[24];uint64_t row=rows+(uint64_t)i*24;
        a->s->read(a->s->context,row,item,24);
        uint32_t size=(uint32_t)rd(a,row+16,4),j=i;
        while(j&&rd(a,rows+(uint64_t)(j-1)*24+16,4)<size) {
            a->s->read(a->s->context,rows+(uint64_t)(j-1)*24,previous,24);
            a->s->write(a->s->context,rows+(uint64_t)j*24,previous,24);j--;
        }
        a->s->write(a->s->context,rows+(uint64_t)j*24,item,24);
    }
    return 0;
}
static int layout_mapping(const struct alloc_services *s,uint64_t b,struct alloc_result *out) {
    struct layout a={s,b,out};out->physical=0;out->stop_pc=0;
    uint32_t count=(uint32_t)rd(&a,b+0xa5410,4);int rc;
    for(uint32_t i=0;i<count;i++) {
        uint64_t d=b+0xa5418+(uint64_t)i*40,n=rd(&a,d+32,4),f=rd(&a,d+36,1);
        uint32_t pool=f&0x20?0:f&0x40?1:2;
        for(uint64_t j=0;j<n;j++) {
            uint64_t va=rd(&a,d+24,8)+(j<<14);
            if((rc=reserve_tables(&a,va,pool,0,0)))return rc;
        }
        for(uint64_t j=0;j<n;j++) {
            uint64_t va=rd(&a,d+24,8)+(j<<14);
            if((rc=reserve_tables(&a,va,2,0,0)))return rc;
        }
    }
    uint64_t end=rd(&a,b+0xa5e20,8);
    for(uint64_t i=0;i<2048;i++)if((rc=reserve_tables(&a,end+(i<<14),2,0,1)))return rc;
    for(uint32_t i=0;i<count;i++) {
        uint64_t d=b+0xa5418+(uint64_t)i*40;
        if(rd(&a,d+36,1)&4)continue;
        rc=commit_leaves(&a,rd(&a,d+24,8),rd(&a,d+16,8),(uint32_t)rd(&a,d+32,4));
        if(rc)return rc;
    }
    if((rc=build_regions(&a)))return rc;
    if(release_flag(&a,0x100,0x89bec))return 1;
    out->stop_pc=b+0x890a4;return 0;
}

int sptm_boot_layout_prefix(const struct alloc_services *s,uint64_t b,
    uint64_t virt,uint64_t phys,uint64_t first,uint64_t size,struct alloc_result *out) {
    struct callback_fault fault={.source=s,.out=out,.status=0};
    const struct alloc_services checked={&fault,checked_read,checked_write,checked_service};
    if(setjmp(fault.escape))return fault.status;
    return layout_prefix(&checked,b,virt,phys,first,size,out);
}
int sptm_boot_layout_mapping(const struct alloc_services *s,uint64_t b,struct alloc_result *out) {
    struct callback_fault fault={.source=s,.out=out,.status=0};
    const struct alloc_services checked={&fault,checked_read,checked_write,checked_service};
    if(setjmp(fault.escape))return fault.status;
    return layout_mapping(&checked,b,out);
}
