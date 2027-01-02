#include "monitor_boot_origin.h"
#include <string.h>

typedef struct {
    vm_monitor_read read;
    void *context;
    vm_monitor_boot_origin_result *out;
    vm_monitor_regions regions;
} source;

static uint64_t little(const uint8_t *p, unsigned n) {
    uint64_t value=0;
    for (unsigned i=0;i<n;i++) value|=(uint64_t)p[i]<<(i*8);
    return value;
}
static void gap(source *s,uint64_t part,uint64_t a,uint64_t n,int status) {
    if (!s->out->first_gap) {
        s->out->first_gap=part;
        s->out->missing=a;
        s->out->width=n;
        s->out->status=status;
    }
}
static int physical(void *ctx,uint64_t a,void *data,size_t n) {
    source *s=ctx;
    s->out->reads++;
    if (n>UINT64_MAX-a || !s->read(s->context,a,data,n)) return 0;
    s->out->bytes+=n;
    return 1;
}
static int location(source *s,uint64_t a,size_t n,uint64_t *pa,uint64_t part) {
    /* The region helper latches its last failure. Each subitem here is an
     * independent query, with the first failure retained in our own result. */
    s->regions.status=VM_REGION_OK;
    if (vm_monitor_region_location(&s->regions,a,n,pa)) return 1;
    gap(s,part,s->regions.missing,s->regions.width,
        s->regions.status==VM_REGION_ABSENT?1:2);
    return 0;
}
static int fetch(source *s,uint64_t a,void *data,size_t n,uint64_t part) {
    uint64_t pa;
    if (!location(s,a,n,&pa,part)) return 0;
    if (!physical(s,pa,data,n)) { gap(s,part,pa,n,1); return 0; }
    return 1;
}
static int scalar(source *s,uint64_t base,uint64_t offset,unsigned n,
                  uint64_t *value,uint64_t part) {
    uint8_t raw[8];
    if (base>UINT64_MAX-offset) {gap(s,part,base,n,2);return 0;}
    if (!fetch(s,base+offset,raw,n,part)) return 0;
    *value=little(raw,n);
    return 1;
}

int vm_monitor_boot_origin(vm_monitor_read read,void *context,uint64_t count_pa,
                           uint64_t rows_pa,uint64_t args,
                           vm_monitor_boot_origin_result *out) {
    if (!out) return 2;
    *out=(vm_monitor_boot_origin_result){0};
    source s={.read=read,.context=context,.out=out};
    if (!read) {gap(&s,VM_ORIGIN_REGION_GAP,count_pa,4,2);return out->status;}
    int rc=vm_monitor_regions_open(&s.regions,physical,&s,count_pa,rows_pa);
    if (rc) {
        gap(&s,VM_ORIGIN_REGION_GAP,s.regions.missing,s.regions.width,
            rc==VM_REGION_PHYSICAL?1:2);
        vm_monitor_regions_close(&s.regions);
        return out->status;
    }
    out->known|=VM_ORIGIN_REGIONS;
    out->region_count=s.regions.count;
    uint8_t debug[48];
    uint64_t magic;
    if (scalar(&s,args,0x60,8,&out->debug_header,VM_ORIGIN_DEBUG_LINK_GAP) &&
        fetch(&s,out->debug_header,debug,sizeof debug,VM_ORIGIN_DEBUG_GAP)) {
        if (memcmp(debug,"DEBG",4) || little(debug+4,4)!=2 || little(debug+8,8)!=3)
            gap(&s,VM_ORIGIN_DEBUG_GAP,out->debug_header,sizeof debug,2);
        else {
            out->known|=VM_ORIGIN_DEBUG;
            out->sptm_header=little(debug+16,8);
            if (scalar(&s,out->sptm_header,0,4,&magic,VM_ORIGIN_HEADER_GAP)) {
                if (!out->sptm_header || magic!=0xfeedfacf)
                    gap(&s,VM_ORIGIN_HEADER_GAP,out->sptm_header,4,2);
                else out->known|=VM_ORIGIN_SPTM_HEADER;
            }
        }
    }
    if (out->known&VM_ORIGIN_SPTM_HEADER) {
        if (out->sptm_header>UINT64_MAX-(0x58258-0x4000))
            gap(&s,VM_ORIGIN_COPY_GAP,out->sptm_header,1160,2);
        else {
            out->copy_va=out->sptm_header+(0x58258-0x4000);
            if (location(&s,out->copy_va,1160,&out->copy_pa,VM_ORIGIN_COPY_GAP))
                out->known|=VM_ORIGIN_COPY;
        }
    }
    if (scalar(&s,args,8,8,&out->args_tree_va,VM_ORIGIN_ARGS_TREE_GAP))
        out->known|=VM_ORIGIN_ARGS_TREE;
    if (out->known&VM_ORIGIN_COPY) {
        if (scalar(&s,out->copy_va,96,8,&out->tree_va,VM_ORIGIN_TREE_GAP))
            out->known|=VM_ORIGIN_TREE;
        if (scalar(&s,out->copy_va,104,4,&out->tree_capacity,VM_ORIGIN_CAPACITY_GAP))
            out->known|=VM_ORIGIN_CAPACITY;
    }
    if ((out->known&(VM_ORIGIN_ARGS_TREE|VM_ORIGIN_TREE))==
        (VM_ORIGIN_ARGS_TREE|VM_ORIGIN_TREE)) {
        if (out->args_tree_va!=out->tree_va)
            gap(&s,VM_ORIGIN_POINTER_GAP,args+8,8,2);
        else out->known|=VM_ORIGIN_POINTER_MATCH;
    }
    if ((out->known&(VM_ORIGIN_TREE|VM_ORIGIN_CAPACITY))==
        (VM_ORIGIN_TREE|VM_ORIGIN_CAPACITY)) {
        if (!out->tree_va || !out->tree_capacity)
            gap(&s,VM_ORIGIN_MAPPING_GAP,out->tree_va,out->tree_capacity,2);
        else if (location(&s,out->tree_va,(size_t)out->tree_capacity,
                          &out->tree_pa,VM_ORIGIN_MAPPING_GAP))
            out->known|=VM_ORIGIN_TREE_MAPPING;
    }
    vm_monitor_regions_close(&s.regions);
    return out->status;
}
