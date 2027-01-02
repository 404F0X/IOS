#ifndef DELAYED_CONTEXT_VIEW_H
#define DELAYED_CONTEXT_VIEW_H
#include "../ane_ap_notify/mmu_runtime_device_mapper.h"

typedef struct {
    mapper_word stop,missing,width,reads,writes,flags,size_and_index,count;
    unsigned status,returned;
} delayed_context_view_result;

/* Real kalloc_type_view_copy(KTV_FIXED,&dw_ctx,&dw_ctx+1,count,false).
 * The caller supplies this Bus's produced DLUT and writable scratch/count.
 * This stage produces processed flags/index/scratch, not a zone or stats.
 * Link with sep_views.c (the existing public-source parser implementation).
 * status: 0=returned, 1=missing read, 2=missing write, 4=unsupported ABI.
 */
int delayed_context_view_ingest_reference(const mapper_bus *,mapper_word count,
    mapper_word return_pc,delayed_context_view_result *);
#endif
