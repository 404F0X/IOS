#include "monitor_regions.h"
#include <stdlib.h>

static uint64_t little(const uint8_t *p,unsigned n) {
    uint64_t x=0;
    for (unsigned i=0;i<n;i++) x|=(uint64_t)p[i]<<(i*8);
    return x;
}

static int failure(vm_monitor_regions *m,int code,uint64_t a,size_t n) {
    m->status=code;
    m->missing=a;
    m->width=n;
    return 0;
}

static int physical(vm_monitor_regions *m,uint64_t a,void *data,size_t n) {
    if (n>UINT64_MAX-a || !m->physical(m->context,a,data,n))
        return failure(m,VM_REGION_PHYSICAL,a,n);
    return 1;
}

void vm_monitor_regions_close(vm_monitor_regions *m) {
    if (m) {
        free(m->rows);
        m->rows=NULL;
    }
}

int vm_monitor_regions_open(vm_monitor_regions *m,vm_monitor_read read,void *context,
                            uint64_t count_pa,uint64_t first_pa) {
    if (!m || !read) return VM_REGION_LAYOUT;
    *m=(vm_monitor_regions){.physical=read,.context=context};
    uint8_t raw[20];
    if (!physical(m,count_pa,raw,4)) return m->status;
    m->count=little(raw,4);
    if (!m->count || m->count>(UINT64_MAX-first_pa)/24 ||
        m->count>SIZE_MAX/sizeof(*m->rows)) {
        failure(m,VM_REGION_LAYOUT,count_pa,4);
        return m->status;
    }
    m->rows=calloc((size_t)m->count,sizeof(*m->rows));
    if (!m->rows) return m->status=VM_REGION_STORAGE;
    for (uint64_t i=0;i<m->count;i++) {
        uint64_t at=first_pa+i*24;
        if (!physical(m,at,raw,sizeof raw)) break;
        vm_monitor_region *row=&m->rows[i];
        row->physical=little(raw,8);
        row->virtual_base=little(raw+8,8);
        row->size=little(raw+16,4)<<14;
        if (row->size>UINT64_MAX-row->physical || row->size>UINT64_MAX-row->virtual_base) {
            failure(m,VM_REGION_LAYOUT,at,sizeof raw);
            break;
        }
    }
    if (m->status) vm_monitor_regions_close(m);
    return m->status;
}

/* Match the original sparse reader's one-region rule. In particular a
 * zero VA marks a physical-only row, not an alias at address zero. */
int vm_monitor_region_location(vm_monitor_regions *m,uint64_t a,size_t n,uint64_t *pa) {
    if (!m || !m->rows || m->status || !pa || !n) return 0;
    const vm_monitor_region *match=NULL;
    for (uint64_t i=0;i<m->count;i++) {
        const vm_monitor_region *r=&m->rows[i];
        if (!r->virtual_base || a<r->virtual_base || n>r->size ||
            a-r->virtual_base>r->size-n) continue;
        if (match) return failure(m,VM_REGION_AMBIGUOUS,a,n);
        match=r;
    }
    if (!match) return failure(m,VM_REGION_ABSENT,a,n);
    *pa=match->physical+(a-match->virtual_base);
    return 1;
}

int vm_monitor_region_read(void *opaque,uint64_t a,void *data,size_t n) {
    vm_monitor_regions *m=opaque;
    uint64_t pa;
    if (!data || !vm_monitor_region_location(m,a,n,&pa)) return 0;
    if (!physical(m,pa,data,n)) return 0;
    m->reads++;
    m->bytes+=n;
    return 1;
}
