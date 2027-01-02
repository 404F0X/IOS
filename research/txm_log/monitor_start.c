#include "monitor_start.h"
#include <string.h>

static int word(void *ctx,uint64_t address,unsigned width,uint64_t *value) {
    if (width>8) return 0;
    *value=0;
    return vm_monitor_region_read(ctx,address,value,width);
}
static int diagnostic(void *ctx,uint32_t pc,uint64_t address,unsigned width,uint8_t *out) {
    (void)pc;
    return vm_monitor_region_read(ctx,address,out,width);
}

typedef struct {
    vm_monitor_regions memory;
    const txm_start_transfer *transfer;
    const txm_log_state *log;
} metadata_source;

static int metadata_read(void *ctx,uint32_t pc,uint64_t address,unsigned width,uint8_t *out) {
    metadata_source *source=ctx;
    if (!diagnostic(&source->memory,pc,address,width,out)) return 0;
    const txm_start_transfer *t=source->transfer;
    if (t && t->observe && address>=source->log->dt &&
        address-source->log->dt<source->log->dt_length)
        t->observe(t->observer,TXM_TREE_READ,(width+7)/8);
    return 1;
}

int txm_monitor_start(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                      unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                      size_t room,txm_monitor_run *r) {
    return txm_monitor_start_list(o,physical,ctx,log,table,room,r,NULL,NULL,NULL);
}

int txm_monitor_start_list(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                           unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                           size_t room,txm_monitor_run *r,txm_read_scalar caller,
                           void *caller_ctx,txm_monitor_pending *pending) {
    return txm_monitor_start_capture(o,physical,ctx,log,table,room,r,caller,caller_ctx,pending,NULL);
}

int txm_monitor_start_capture(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                              unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                              size_t room,txm_monitor_run *r,txm_read_scalar caller,
                              void *caller_ctx,txm_monitor_pending *pending,txm_model_seed *seed) {
    return txm_monitor_start_paths(o,physical,ctx,log,table,room,r,caller,caller_ctx,pending,seed,NULL);
}

int txm_monitor_start_paths(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                            unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                            size_t room,txm_monitor_run *r,txm_read_scalar caller,
                            void *caller_ctx,txm_monitor_pending *pending,txm_model_seed *seed,
                            txm_startup_path *normal) {
    return txm_monitor_start_connected(o,physical,ctx,log,table,room,r,caller,caller_ctx,
                                       pending,seed,normal,NULL);
}

int txm_monitor_start_connected(const txm_monitor_options *o,vm_monitor_read physical,void *ctx,
                                unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                                txm_monitor_run *r,txm_read_scalar caller,void *caller_ctx,
                                txm_monitor_pending *pending,txm_model_seed *seed,
                                txm_startup_path *normal,const txm_start_transfer *transfer) {
    if (!o || !physical || !log || !table || !r ||
        (transfer && (!normal || !transfer->receive || !transfer->resumed ||
                      transfer->resumed==&r->cold))) return -1;
    if (seed) seed->image=0;
    if (normal) memset(normal,0,sizeof *normal);
    *r=(txm_monitor_run){.stage=TXM_MONITOR_REGIONS};
    if (pending) *pending=(txm_monitor_pending){0};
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
    if (!rc && r->cold.stop==0x20808 && pending) {
        r->stage=TXM_MONITOR_RECORD;
        if (!caller || txm_record_request(&r->cold,&r->input,0,caller,caller_ctx,&pending->call)) {
            pending->waiting_for_list=1;
            goto done;
        }
        if (r->cold.stop!=0x2084c) goto done;
        rc=txm_record_location(&r->cold,&pending->call,word,&memory,&pending->physical);
        if (!rc) pending->kind=0x23;
        goto done;
    }
    if (rc || r->cold.stop!=0x20894) goto done;
    const txm_cold_state *source=&r->cold;
    /* The TXM text header occupies the page after the image base. The
     * catalog identity and the named TXM-ro placement were checked above. */
    uint64_t header=r->inventory.catalog.images[1].header;
    if (header<0x4000) {rc=-1;goto done;}
    if (normal) {
        /* Borrow the read-only translation rows. Each path has separate
         * accounting so one missing read cannot poison the other path. */
        txm_startup_metadata_init(header-0x4000,&normal->metadata);
        if (transfer) {
            rc=transfer->receive(transfer->receiver,r,transfer->resumed,&normal->metadata);
            if (rc) goto done;
            source=transfer->resumed;
        }
        metadata_source reader={memory,transfer,&source->log};
        normal->attempted=1;
        normal->status=txm_startup_metadata_lookup(source,header-0x4000,metadata_read,
                                                   &reader,&normal->metadata);
    }
    r->stage=TXM_MONITOR_MODEL;
    if (seed) {
        seed->image=header-0x4000;
        seed->state=source->log;
        memcpy(seed->buffer,log,TXM_LOG_BYTES);
    }
    if (normal) {
        txm_model_seed *runtime=&normal->runtime;
        runtime->image=header-0x4000;
        runtime->state=source->log;
        memcpy(runtime->buffer,log,TXM_LOG_BYTES);
        rc=txm_model_bus(&runtime->state,runtime->buffer,runtime->image,
                         diagnostic,&memory,&r->model);
    } else {
        /* Existing diagnostic-only entry points return the model log in
         * the supplied buffer. They have no separate startup recipient. */
        rc=txm_model_bus(&r->cold.log,log,header-0x4000,diagnostic,&memory,&r->model);
    }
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
