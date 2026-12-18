#include "monitor_cpu_first.h"
#include "pmap_bootstrap_cpu_selection.h"
#include <stdlib.h>
#include <string.h>

static uint64_t little(const unsigned char *p,unsigned n) {
    uint64_t v=0;
    for (unsigned i=0;i<n;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}

int vm_monitor_cpu_first(vm_monitor_read physical,void *ctx,uint64_t count_pa,uint64_t rows_pa,
                         const vm_monitor_boot_recipient_result *ap,
                         const vm_monitor_cpu_inventory_result *inv,
                         const vm_monitor_cpu_seed *seed,vm_monitor_cpu_first_result *out) {
    if (!out) return -1;
    *out=(vm_monitor_cpu_first_result){.status=-1};
    if (!physical || !ap || !inv || !seed || ap->status || inv->status ||
        ap->copy.stage!=VM_KERNEL_COPY_DONE || !inv->completed ||
        inv->cpus_matches!=1 || inv->completed!=inv->declared_children ||
        memchr(ap->boot_written+96,0,12)) return -1;
    const uint64_t root=little(ap->boot+96,8),capacity=little(ap->boot+104,4);
    if (root!=inv->tree || inv->tree_bytes>capacity || inv->cpus<root ||
        inv->cpus_end<=inv->cpus || inv->cpus_end-root>inv->tree_bytes ||
        little(seed->info+4,4) || little(seed->info+12,4)) return out->status=-2;
    out->subtree_bytes=inv->cpus_end-inv->cpus;
    if (out->subtree_bytes>SIZE_MAX) return out->status=-2;
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,physical,ctx,count_pa,rows_pa);
    unsigned char *subtree=NULL;
    if (!rc) {
        subtree=malloc((size_t)out->subtree_bytes);
        if (!subtree) {
            vm_monitor_regions_close(&memory);
            return out->status=-3;
        }
        if (!vm_monitor_region_read(&memory,inv->cpus,subtree,(size_t)out->subtree_bytes))
            rc=1;
    }
    out->missing=memory.missing;
    out->width=memory.width;
    vm_monitor_regions_close(&memory);
    if (rc) {
        free(subtree);
        return out->status=1;
    }
    vm_boot_topology_cursor cursor;
    unsigned char offsets[16];
    vm_boot_topology_rows_begin(&cursor,UINT64_MAX,offsets);
    out->output=*seed;
    vm_monitor_cpu_seed *s=&out->output;
    rc=vm_boot_topology_rows_next(subtree,(size_t)out->subtree_bytes,s->cpus,s->clusters,
                                  s->info,&s->config_correct,&cursor);
    free(subtree);
    out->visited=cursor.visited;
    if (rc!=1) return out->status=rc<0 ? -4 : 2;
    out->logical=(uint32_t)little(s->cpus,4);
    out->physical=(uint32_t)little(s->cpus+4,4);
    out->cluster=(uint32_t)little(s->cpus+8,4);
    out->cluster_type=(uint32_t)little(s->cpus+0x10,4);
    out->boot_cpu_selected=little(s->info+0x28,8)!=0;
    out->boot_cluster_selected=little(s->info+0x30,8)!=0;
    out->registration_pending=1;
    return out->status=0;
}
