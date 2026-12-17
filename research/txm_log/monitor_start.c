#include "monitor_start.h"

static int word(void *ctx,uint64_t address,unsigned width,uint64_t *value) {
    if (width>8) return 0;
    *value=0;
    return vm_monitor_region_read(ctx,address,value,width);
}
static int diagnostic(void *ctx,uint32_t pc,uint64_t address,unsigned width,uint8_t *out) {
    (void)pc;
    return vm_monitor_region_read(ctx,address,out,width);
}

int txm_monitor_start(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                      unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                      size_t room,txm_monitor_run *r) {
    if (!o || !physical || !log || !table || !r) return -1;
    *r=(txm_monitor_run){.stage=TXM_MONITOR_REGIONS};
    vm_monitor_regions memory;
    int rc=vm_monitor_regions_open(&memory,physical,ctx,o->count_pa,o->rows_pa);
    if (rc) goto done;
    r->stage=TXM_MONITOR_INPUT;
    r->input.log.reserved[1]=o->records|((uint64_t)o->entries<<32);
    r->input.log.features=o->features;
    r->input.log.pad[1]=o->list;
    r->input.extra=o->extra;
    rc=txm_monitor_input(&r->input,vm_monitor_region_read,&memory,o->monitor,o->args,&r->inventory);
    if (rc) goto done;
    r->stage=TXM_MONITOR_COLD;
    rc=txm_cold_start(&r->cold,&r->input,word,&memory,log,table,room);
    if (rc || r->cold.stop!=0x20894) goto done;
    /* The TXM text header occupies the page after the image base. The
     * catalog identity and the named TXM-ro placement were checked above. */
    uint64_t header=r->inventory.catalog.images[1].header;
    if (header<0x4000) {rc=-1;goto done;}
    r->stage=TXM_MONITOR_MODEL;
    rc=txm_model_bus(&r->cold.log,log,header-0x4000,diagnostic,&memory,&r->model);
done:
    r->rows=memory.count;
    r->reads=memory.reads;
    r->bytes=memory.bytes;
    r->missing=memory.missing;
    r->width=memory.width;
    r->memory_status=memory.status;
    r->component_status=rc;
    vm_monitor_regions_close(&memory);
    return rc;
}
