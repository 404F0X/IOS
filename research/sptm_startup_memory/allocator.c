/* Readable reconstruction of target 87334; source is 21G101 SPTM words.
 * PAC, stack and register effects belong to runtime.py, not this data API. */
#include "allocator.h"
#include <string.h>

struct allocation {
    const struct alloc_services *s;
    struct alloc_result *out;
    uint64_t b;
};
static int read_value(struct allocation *a, uint64_t p, unsigned n, uint64_t *v) {
    uint8_t buf[8] = {0};
    if (a->s->read(a->s->context, p, buf, n)) return -1;
    *v = 0;
    for (unsigned i=0; i<n; ++i) *v |= (uint64_t)buf[i] << (8*i);
    return 0;
}
static int write_value(struct allocation *a, uint64_t p, unsigned n, uint64_t v) {
    uint8_t buf[8];
    for (unsigned i=0; i<n; ++i) buf[i] = (uint8_t)(v >> (8*i));
    return a->s->write(a->s->context, p, buf, n);
}
static int stop(struct allocation *a, uint64_t pc) {
    a->out->stop_pc = a->b + pc;
    return 1;
}
static int service(struct allocation *a, uint64_t pc, uint64_t x0,
                   uint64_t x1, uint64_t *result) {
    a->out->stop_pc = a->b + pc;
    if (!a->s->service) return 1;
    int rc = a->s->service(a->s->context, a->b+pc, x0, x1, result);
    if (!rc) a->out->stop_pc = 0;
    return rc;
}
static int pa_to_va(struct allocation *a, uint64_t pa, uint64_t *va) {
    uint64_t flags, count, phys, virtual, pages, base;
    if (read_value(a,a->b+0xa53f8,8,&flags)) return -1;
    if (!(flags & 0x100)) {
        if (read_value(a,a->b+0x5bb40,8,&base) ||
            read_value(a,a->b+0x59220,8,&virtual)) return -1;
        *va = pa-base+virtual;
        return 0;
    }
    if (read_value(a,a->b+0xa5a58,4,&count)) return -1;
    for (uint64_t i=0; i<count; ++i) {
        uint64_t row = a->b+0xa5a60+i*24;
        if (read_value(a,row,8,&phys) || read_value(a,row+8,8,&virtual) ||
            read_value(a,row+16,4,&pages)) return -1;
        if (pa>=phys && pa<phys+(pages<<14)) { *va = pa-phys+virtual; return 0; }
    }
    return service(a,0x8d558,pa,0,va);
}

int sptm_boot_allocate(const struct alloc_services *s, uint64_t b,
                       uint32_t kind, uint32_t pages, uint32_t pool,
                       struct alloc_result *out) {
    struct allocation a = {s,out,b};
    uint64_t flags, start, used, counter, base, limit, last, va, metadata;
    uint8_t zero[0x4000] = {0};
    out->stop_pc = 0;
    if (read_value(&a,b+0xa53f8,8,&flags)) return -1;
    if (flags & 0x800) return stop(&a,0x8770c);
    switch (pool) {
    case 0: counter=b+0x5920c; last=b+0x59208; break;
    case 1: counter=b+0x59214; last=b+0x59210; break;
    case 2: counter=b+0x59204; last=b+0x59200; break;
    default: return stop(&a,0x87790);
    }
    if (read_value(&a,counter,4,&used) || read_value(&a,last,4,&start) ||
        read_value(&a,b+0x5bb40,8,&base)) return -1;
    start=(uint32_t)(start+used);
    if (pool!=2) {
        last=base+((uint64_t)(uint32_t)(start+pages-1)<<14);
        int rc=pa_to_va(&a,last,&va);
        if (rc) return rc;
        if (pool==0) limit=b+0x58000;
        else if (read_value(&a,b+0x59218,8,&limit)) return -1;
        if (va>=limit) return stop(&a,pool==0?0x87760:0x87778);
    }
    if (write_value(&a,counter,4,(uint32_t)(used+pages))) return -1;
    uint32_t end=(uint32_t)(start+pages);
    if (start<end) {
        if (read_value(&a,b+0x594e0,8,&metadata)) return -1;
        for (uint64_t i=start; i<end; ++i) {
            uint64_t pa=base+(i<<14), attribute, ignored;
            if (write_value(&a,metadata+i*16+2,1,kind)) return -1;
            int rc=pa_to_va(&a,pa,&va);
            if (rc) return rc;
            if (s->write(s->context,va,zero,sizeof zero)) return -1;
            if (read_value(&a,b+0xa53f8,8,&flags)) return -1;
            if (!(flags&0x100)) continue;
            if (read_value(&a,b+0x5bb50+(uint64_t)kind*0x38+7,1,&attribute)) return -1;
            /* LSR X26,X8,X19 masks the shift to six bits. */
            uint64_t restricted=(UINT64_C(0x0048000002000002)>>(kind&63))&1;
            rc=pa_to_va(&a,pa,&va);
            if (rc) return rc;
            rc=service(&a,restricted?0x8789c:0x877a8,va,restricted?1:attribute,&ignored);
            if (rc) return rc;
        }
    }
    out->physical=base+(start<<14);
    return 0;
}
