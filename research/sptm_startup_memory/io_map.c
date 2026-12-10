/* Readable complete8829c wrapper with explicit actual reserve/commit calls.
 * Its reservation service is87de4; commit is8810c. Failure preserves the
 * counter stores that precede the callee, and skips post-call publications.
 */
#include <stdint.h>
#include <stddef.h>
#include "allocator.h"

static int reserve_read(const struct alloc_services *s,uint64_t a,unsigned n,uint64_t *v) {
    uint8_t bytes[8]={0};
    if(s->read(s->context,a,bytes,n))return -1;
    *v=0;for(unsigned i=0;i<n;i++)*v|=(uint64_t)bytes[i]<<(8*i);
    return 0;
}
static int reserve_virtual(const struct alloc_services *s,uint64_t b,uint64_t pa,uint64_t *va) {
    uint64_t flags,count,physical,virtual,pages;
    if(reserve_read(s,b+0xa53f8,8,&flags))return -1;
    if(!(flags&0x100)) {
        if(reserve_read(s,b+0x5bb40,8,&physical)||reserve_read(s,b+0x59220,8,&virtual))return -1;
        *va=pa-physical+virtual;return 0;
    }
    if(reserve_read(s,b+0xa5a58,4,&count))return -1;
    for(uint64_t i=0;i<count;i++) {
        uint64_t row=b+0xa5a60+i*24;
        if(reserve_read(s,row,8,&physical)||reserve_read(s,row+8,8,&virtual)||
           reserve_read(s,row+16,4,&pages))return -1;
        if(pa>=physical&&pa<physical+(pages<<14)){*va=pa-physical+virtual;return 0;}
    }
    return s->service(s->context,b+0x8d558,pa,0,va);
}

/* Independent87de4 read/allocate prefix. A successful new allocation needs
 * further table-publication architecture; it stops at87f34 rather than
 * reporting a completed reservation. The saved input fails the allocation.
 */
int sptm_boot_io_reserve_prefix(const struct alloc_services *s,uint64_t b,
                              const uint64_t args[6],struct alloc_result *out) {
    uint64_t physical,table,shift,mask,pte,flags;
    int rc;
    out->physical=0;out->stop_pc=0;
    if(!args[1]&&args[3]!=9){out->stop_pc=b+0x880cc;return 1;}
    if(args[3]!=9&&args[3]!=0x13){out->stop_pc=b+0x880f8;return 1;}
    if(reserve_read(s,b+0x5bb30,8,&physical))return -1;
    if((rc=reserve_virtual(s,b,physical,&table)))return rc;
    for(uint64_t level=1;level<(uint32_t)args[4];level++) {
        uint64_t geometry=b+0xfc80+level*0x38;
        if(reserve_read(s,geometry+0x10,8,&shift)||reserve_read(s,geometry+0x18,8,&mask))return -1;
        uint64_t slot=table+(uint32_t)((args[0]&mask)>>(shift&63))*8;
        if(reserve_read(s,slot,8,&pte))return -1;
        if((pte&3)!=3) {
            if(reserve_read(s,b+0xa53f8,8,&flags))return -1;
            if(flags&0x800){out->stop_pc=b+0x88080;return 1;}
            uint32_t pool=level==2?(uint32_t)args[1]:level==1?(uint32_t)args[2]:0;
            rc=sptm_boot_allocate(s,b,9,1,pool,out);
            if(rc)return rc;
            out->stop_pc=b+0x87f34;return 1;
        }
        if((rc=reserve_virtual(s,b,pte&UINT64_C(0xfffffffff000),&table)))return rc;
    }
    return 0;
}
struct io_services {
    void *context;
    int (*read)(void *,uint64_t,unsigned,uint64_t *);
    int (*write)(void *,uint64_t,unsigned,uint64_t);
    int (*call)(void *,uint64_t,const uint64_t *,unsigned);
};
struct io_result {uint64_t mapped,stop_pc;};
int sptm_boot_io_map(const struct io_services *s,uint64_t b,uint64_t physical,
                    uint32_t pages,uint32_t attribute,struct io_result *out) {
    uint64_t flags,cursor,count;
    int rc;
    out->mapped=0;out->stop_pc=0;
    if(s->read(s->context,b+0xa53f8,8,&flags))return -1;
    if(flags&0x20000){out->stop_pc=b+0x883a0;return 1;}
    if(s->read(s->context,b+0xa53f8,8,&flags))return -1;
    if(flags&0x400) {
        if(s->read(s->context,b+0xa5400,4,&count))return -1;
        count=(uint32_t)(count+pages);
        if(count>=0x259){out->stop_pc=b+0x883bc;return 1;}
        if(s->write(s->context,b+0xa5400,4,count))return -1;
    }
    if(s->read(s->context,b+0xa5408,8,&cursor))return -1;
    uint64_t size=(uint64_t)pages<<14,end=cursor+size,at=cursor;
    if(at<end) {
        do {
            uint64_t args[6]={at,2,0,9,3,1};
            out->stop_pc=b+0x87de4;
            if((rc=s->call(s->context,out->stop_pc,args,6)))return rc;
            at+=0x4000;
        }while(at<end);
        if(s->read(s->context,b+0xa5408,8,&cursor))return -1;
    }
    unsigned shift=(attribute*8)&31;
    uint64_t args[5]={cursor,physical,pages,1,(UINT32_C(0x10003)>>shift)&255};
    out->stop_pc=b+0x8810c;
    if((rc=s->call(s->context,out->stop_pc,args,5)))return rc;
    if(s->read(s->context,b+0xa5408,8,&count))return -1;
    if(s->write(s->context,b+0xa5408,8,count+size))return -1;
    if(s->read(s->context,b+0xa7e38,4,&count))return -1;
    if(s->write(s->context,b+0xa7e38,4,(uint32_t)(count+pages)))return -1;
    out->mapped=cursor;out->stop_pc=0;
    return 0;
}
