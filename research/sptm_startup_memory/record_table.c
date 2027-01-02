/* Independent data semantics for88770's88d10 allocation/publication fragment.
 * Existing allocator.c supplies the complete readable87334 implementation.
 */
#include "allocator.h"
static int readv(const struct alloc_services *s,uint64_t p,unsigned n,uint64_t *v) {
    uint8_t bytes[8]={0};
    if(s->read(s->context,p,bytes,n))return -1;
    *v=0;for(unsigned i=0;i<n;i++)*v|=(uint64_t)bytes[i]<<(8*i);
    return 0;
}
static int writev(const struct alloc_services *s,uint64_t p,unsigned n,uint64_t v) {
    uint8_t bytes[8];for(unsigned i=0;i<n;i++)bytes[i]=(uint8_t)(v>>(8*i));
    return s->write(s->context,p,bytes,n);
}
int sptm_record_table_publish(const struct alloc_services *s,uint64_t b,struct alloc_result *out) {
    int rc=sptm_boot_allocate(s,b,2,1,0,out);
    if(rc)return rc;
    uint64_t pa=out->physical,va=0,flags,count,phys,base,pages;
    if(readv(s,b+0xa53f8,8,&flags))return -1;
    if(flags&0x100) {
        if(readv(s,b+0xa5a58,4,&count))return -1;
        for(uint64_t i=0;i<count;i++) {
            uint64_t row=b+0xa5a60+i*24;
            if(readv(s,row,8,&phys)||readv(s,row+8,8,&base)||readv(s,row+16,4,&pages))return -1;
            if(pa>=phys&&pa<phys+(pages<<14)){va=base+pa-phys;break;}
        }
        if(!va){out->stop_pc=b+0x8d558;return 1;}
    } else {
        if(readv(s,b+0x5bb40,8,&phys)||readv(s,b+0x59220,8,&base))return -1;
        va=base+pa-phys;
    }
    if(writev(s,b+0x594d0,8,va)||writev(s,b+0xa53f8,8,flags|0x40))return -1;
    if(flags&0x40){out->stop_pc=b+0x89be4;return 1;}
    out->stop_pc=0;
    return 0;
}

/* First non-SKIO range's actual metadata record at8a264..8a27b. */
int sptm_record_first_range(const struct alloc_services *s,uint64_t b,
                          uint32_t index,uint64_t physical,uint32_t pages) {
    uint64_t table,ordinal;
    if(readv(s,b+0x594d0,8,&table)||readv(s,b+0xa7e38,4,&ordinal))return -1;
    uint64_t row=table+(uint64_t)index*16;
    return writev(s,row+2,1,0x1a)||writev(s,row+8,4,(uint32_t)(physical>>14))||
           writev(s,row+12,2,pages)||writev(s,row+14,1,7)||writev(s,row+4,4,ordinal);
}
