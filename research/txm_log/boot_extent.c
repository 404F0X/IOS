/* 21G101 serial caller of the external page service. The monitor supplies
 * any actual page operations. A request observer has no access to file data. */
#include "boot_range.h"

int txm_boot_extent_prepare(txm_cold_state *s,const txm_boot_range *range,
                            txm_read_scalar read,txm_page_request request,void *ctx,
                            txm_boot_extent *out) {
    return txm_boot_extent_progress(s,range,read,request,ctx,out,NULL,NULL);
}

int txm_boot_extent_progress(txm_cold_state *s,const txm_boot_range *range,
                             txm_read_scalar read,txm_page_request request,void *ctx,
                             txm_boot_extent *out,txm_counter_observe changed,void *observer) {
    if (!s || !range || !out || !read || !request ||
        txm_log_range_error(range->physical,range->rounded) ||
        (range->rounded&0x3fff) || (range->rounded>>14)>UINT32_MAX) return -1;
    s->query_count=0;
    out->requests=0;
    for (uint64_t i=0;i<range->rounded;i+=0x4000) {
        if (!request(ctx,range->physical+i,0,0x31,0)) return -2;
        ++out->requests;
        out->accounted+=0x4000;
        if (changed) changed(observer,out->accounted);
    }
    uint64_t mapped;
    int rc=txm_cold_resolve(s,read,ctx,range->physical,&mapped);
    if (rc || txm_log_range_error(mapped,range->rounded)) return -3;
    /* The range helper passed its page-rounded count as the original
     * length. The actual file length is kept separately by the loader. */
    out->base=mapped;
    out->capacity=out->length=range->rounded;
    return 0;
}

/* The iBoot container has a directory before its modules, as described by
 * bsd/sys/trust_caches.h. An individual IPSW module lacks this directory.
 * The ordinary caller never reads beyond the first two words in this case. */
int txm_boot_index_start(txm_cold_state *s,const txm_boot_extent *in,
                         txm_read_scalar read,void *ctx) {
    if (!s || !in || !read || in->capacity<4 || in->length>in->capacity) return -1;
    uint64_t count,offset;
    if (!read(ctx,in->base,4,&count)) return -2;
    /* Leave other branches pending at their own unmodeled input. */
    if (!count || count>=0x3fffffff || 4+4*count>in->length) return -3;
    if (!read(ctx,in->base+4,4,&offset)) return -2;
    if (offset>=in->capacity) {
        s->stop=0x20bdc;
        s->diagnostic=0x25;
        s->detail=0;
    } else {
        s->stop=0x1d028;
    }
    return 0;
}
