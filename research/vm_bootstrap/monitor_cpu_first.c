#include "monitor_cpu_first.h"
#include <stdlib.h>
#include <string.h>

static uint64_t little(const unsigned char *p,unsigned n) {
    uint64_t v=0;
    for (unsigned i=0;i<n;i++) v|=(uint64_t)p[i]<<(8*i);
    return v;
}

typedef struct {
    uint64_t tree,tree_bytes,cpus,cpus_end;
} cpu_span;

static int first_row(const unsigned char *subtree,const vm_monitor_cpu_seed *seed,
                     vm_monitor_cpu_first_result *out,vm_boot_topology_cursor *cursor,
                     unsigned char offsets[16]) {
    vm_boot_topology_rows_begin(cursor,out->arguments.mask,offsets);
    cursor->cpu_limit=out->arguments.limit;
    out->output=*seed;
    vm_monitor_cpu_seed *s=&out->output;
    if (out->arguments.limit_present && out->arguments.mask_present) s->config_correct=0;
    int rc=vm_boot_topology_rows_next(subtree,(size_t)out->subtree_bytes,s->cpus,s->clusters,
                                      s->info,&s->config_correct,cursor);
    out->visited=cursor->visited;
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

int vm_monitor_cpu_projected_first(const unsigned char *tree,size_t bytes,
                                   const vm_monitor_pe_result *pe,const vm_monitor_cpu_seed *seed,
                                   const vm_boot_cpu_options *arguments,vm_monitor_cpu_first_result *out,
                                   vm_boot_topology_cursor *cursor,unsigned char offsets[16]) {
    if (!out) return -1;
    *out=(vm_monitor_cpu_first_result){.status=-1};
    if (!tree || !pe || pe->status || pe->stage!=VM_MONITOR_PE_DONE || pe->serialized!=bytes ||
        pe->cpus<pe->tree || pe->cpus_end<=pe->cpus || pe->cpus_end-pe->tree>bytes ||
        !seed || little(seed->info+4,4) || little(seed->info+12,4) ||
        !arguments || !cursor || !offsets) return -1;
    out->arguments=*arguments;
    out->subtree_bytes=pe->cpus_end-pe->cpus;
    return first_row(tree+(pe->cpus-pe->tree),seed,out,cursor,offsets);
}

static int walk(vm_monitor_read physical,void *ctx,uint64_t count_pa,uint64_t rows_pa,
                const vm_monitor_boot_recipient_result *ap,const cpu_span *span,
                const vm_monitor_cpu_seed *seed,vm_monitor_cpu_first_result *out,
                vm_monitor_cpu_rows_result *rows,vm_monitor_cpu_row_observer observe,
                void *observer_ctx) {
    if (rows) *rows=(vm_monitor_cpu_rows_result){.status=-1};
    if (!out) return -1;
    *out=(vm_monitor_cpu_first_result){.status=-1};
    if (!physical || !ap || !span || !seed || ap->status ||
        ap->copy.stage!=VM_KERNEL_COPY_DONE ||
        memchr(ap->boot_written+96,0,12)) return -1;
    const uint64_t root=little(ap->boot+96,8),capacity=little(ap->boot+104,4);
    if (root!=span->tree || span->tree_bytes>capacity || span->cpus<root ||
        span->cpus_end<=span->cpus || span->cpus_end-root>span->tree_bytes ||
        little(seed->info+4,4) || little(seed->info+12,4)) return out->status=-2;
    /* PE_boot_args() returns the AP's own copy. Only the written prefix
     * through the first NUL is needed. Never use the TXM command source. */
    size_t room=0;
    while (room<1024 && ap->boot_written[0x6c+room]) {
        ++room;
        if (!ap->boot[0x6c+room-1]) break;
    }
    if (vm_boot_cpu_arguments(ap->boot+0x6c,room,&out->arguments)) return out->status=-5;
    out->subtree_bytes=span->cpus_end-span->cpus;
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
        if (!vm_monitor_region_read(&memory,span->cpus,subtree,(size_t)out->subtree_bytes))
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
    rc=first_row(subtree,seed,out,&cursor,offsets);
    if (rc) {free(subtree);return rc;}
    if (rows) {
        rows->output=out->output;
        rows->cursor=cursor;
        memcpy(rows->offsets,offsets,sizeof offsets);
        vm_monitor_cpu_seed *s=&rows->output;
        do {
            if (observe) observe(observer_ctx,s,&rows->cursor);
            rc=vm_boot_topology_rows_next(subtree,(size_t)out->subtree_bytes,s->cpus,s->clusters,
                                          s->info,&s->config_correct,&rows->cursor);
        } while (rc==1);
        rows->status=rc;
        if (!rc)
            rows->affine_slots=vm_boot_topology_rows_offsets(&rows->cursor,rows->offsets);
    }
    free(subtree);
    return out->status=0;
}

int vm_monitor_cpu_from_pe(vm_monitor_read physical,void *ctx,uint64_t count_pa,uint64_t rows_pa,
                           const vm_monitor_boot_recipient_result *ap,const vm_monitor_pe_result *pe,
                           const vm_monitor_cpu_seed *seed,vm_monitor_cpu_first_result *out,
                           vm_monitor_cpu_rows_result *rows,vm_monitor_cpu_row_observer observe,
                           void *observer_ctx) {
    cpu_span span;
    int ready=pe && !pe->status && pe->stage==VM_MONITOR_PE_DONE;
    if (ready) span=(cpu_span){pe->tree,pe->serialized,pe->cpus,pe->cpus_end};
    return walk(physical,ctx,count_pa,rows_pa,ap,ready ? &span : NULL,seed,out,rows,observe,observer_ctx);
}

int vm_monitor_cpu_walk(vm_monitor_read physical,void *ctx,uint64_t count_pa,uint64_t rows_pa,
                        const vm_monitor_boot_recipient_result *ap,const vm_monitor_cpu_inventory_result *inv,
                        const vm_monitor_cpu_seed *seed,vm_monitor_cpu_first_result *out,
                        vm_monitor_cpu_rows_result *rows,vm_monitor_cpu_row_observer observe,
                        void *observer_ctx) {
    cpu_span span;
    int ready=inv && !inv->status && inv->completed && inv->cpus_matches==1 &&
              inv->completed==inv->declared_children;
    if (ready) span=(cpu_span){inv->tree,inv->tree_bytes,inv->cpus,inv->cpus_end};
    return walk(physical,ctx,count_pa,rows_pa,ap,ready ? &span : NULL,seed,out,rows,observe,observer_ctx);
}

int vm_monitor_cpu_first(vm_monitor_read physical,void *ctx,uint64_t count_pa,uint64_t rows_pa,
                         const vm_monitor_boot_recipient_result *ap,
                         const vm_monitor_cpu_inventory_result *inv,
                         const vm_monitor_cpu_seed *seed,vm_monitor_cpu_first_result *out) {
    return vm_monitor_cpu_walk(physical,ctx,count_pa,rows_pa,ap,inv,seed,out,NULL,NULL,NULL);
}
