#include "monitor_globals.h"
#include <string.h>

typedef txm_global_stream writer;

static int locate(uint32_t off,size_t n) {
    static const uint32_t windows[][2]={
        {0x10428,192},{0x10670,16},{0x12500,144},{0x5c364,8},{0x5cb90,8},{0x5cc28,12}
    };
    unsigned base=0;
    for (size_t i=0;i<sizeof windows/sizeof windows[0];i++) {
        uint32_t start=windows[i][0],size=windows[i][1];
        if (off>=start && off-start<size && n<=size-(off-start)) return (int)(base+off-start);
        base+=size;
    }
    return -1;
}

int txm_monitor_global_read(const txm_global_image *image,uint32_t off,void *out,size_t n) {
    if (!image || !out || !n) return 0;
    int at=locate(off,n);
    if (at<0 || memchr(image->written+at,0,n)) return 0;
    memcpy(out,image->bytes+at,n);
    return 1;
}

int txm_monitor_global_resume(const txm_global_image *image,txm_cold_state *out,
                              txm_global_transfer *report) {
    if (!report) return -1;
    *report=(txm_global_transfer){.status=-1};
    if (!image || !out || image->status || image->stop!=0x20894) return -1;
    txm_cold_state next={.stop=image->stop};
    /* Copy into a private recipient so a missing field cannot publish
     * a mixture of stale and new values. The two region anchors are the
     * only config members consulted by the following caller lookup. */
#define TAKE(offset,field) do { \
    if (!txm_monitor_global_read(image,offset,&next.field,sizeof next.field)) { \
        report->missing=offset; report->width=sizeof next.field; return report->status=1; \
    } \
    report->reads++; report->bytes+=sizeof next.field; \
} while (0)
    TAKE(0x104b0,log.cursor);
    TAKE(0x10440,log.base);
    TAKE(0x10448,log.capacity);
    TAKE(0x10450,log.length);
    TAKE(0x10458,log.dt);
    TAKE(0x10460,log.dt_length);
    TAKE(0x10670,log.bootargs);
    TAKE(0x5cc28,log.allocated);
    TAKE(0x5c364,log.tickets);
    TAKE(0x5c368,log.completed);
    TAKE(0x1042c,log.dit);
    TAKE(0x10468,log.dt_ready);
    TAKE(0x10438,table);
    TAKE(0x10430,entries);
#undef TAKE
    if (!txm_monitor_global_read(image,0x12508,next.config+8,16)) {
        report->missing=0x12508;
        report->width=16;
        return report->status=1;
    }
    report->reads++;
    report->bytes+=16;
    *out=next;
    return report->status=0;
}

static void store(writer *w,uint32_t pc,uint32_t off,unsigned width,uint64_t value) {
    txm_global_image *r=w->out;
    int at=locate(off,width);
    if (r->status) return;
    if (at<0 || !width || width>8) {r->status=-2;return;}
    for (unsigned i=0;i<width;i++) {
        if (!r->written[at+i]) r->unique_bytes++;
        r->written[at+i]=1;
        r->bytes[at+i]=(unsigned char)(value>>(8*i));
    }
    r->writes++;
    r->bytes_stored+=width;
    if (w->observe) w->observe(w->context,pc,off,width,value);
}

static void config(writer *w,const txm_cold_state *s,unsigned pc,unsigned off,unsigned n) {
    uint64_t value=0;
    memcpy(&value,s->config+off,n);
    store(w,pc,0x12500+off,n,value);
}

static void message(writer *w,uint32_t ordinal) {
    store(w,0x1cd64,0x5c364,4,ordinal);
    store(w,0x1cdf8,0x5c368,4,ordinal);
}

int txm_monitor_globals(const txm_monitor_run *run,const txm_startup_path *path,
                        const txm_account_result *account,txm_global_observer observe,
                        void *context,txm_global_image *out) {
    writer w={out,observe,context,NULL,NULL};
    int rc=txm_monitor_global_cold(&w,run);
    if (rc || !path || !path->attempted) return rc;
    rc=txm_monitor_global_metadata(&w,&path->metadata);
    if (rc) return rc;
    if (!path->status && account && account->extent.requests<=path->metadata.range.rounded/0x4000)
        for (uint32_t j=0;j<account->extent.requests;j++)
            txm_monitor_global_counter(&w,account->initial+(j+1u)*0x4000u);
    return txm_monitor_global_finish(&w,path,account);
}

int txm_monitor_global_cold(txm_global_stream *stream,const txm_monitor_run *run) {
    if (!stream || !stream->out) return -1;
    txm_global_image *out=stream->out;
    *out=(txm_global_image){0};
    if (!run || run->cold.stop!=0x20894 || !run->cold.table ||
        (uint32_t)run->input.log.reserved[1]) return out->status=-1;
    writer w=*stream;
    const txm_cold_state *s=&run->cold;
    const txm_log_state *log=&s->log;
    /* Fresh serial log, no initial tickets. A diagnostic branch is a
     * different state and must not be used to reconstruct this stream. */
    if (log->completed!=2u+log->dit || log->tickets!=log->completed ||
        log->allocated!=TXM_LOG_BYTES+s->table_bytes) return out->status=-1;
    uint32_t version;
    memcpy(&version,run->input.config,4);
    for (unsigned i=0;i<5;i++) {
        config(&w,s,0x41e40+20*i,8+16*i,8);
        config(&w,s,0x41e48+20*i,16+16*i,8);
    }
    config(&w,s,0x41ea4,0x58,4);
    config(&w,s,0x41eb0,0x60,8);
    config(&w,s,0x41eb8,0x68,8);
    config(&w,s,0x41ec4,0x70,4);
    if (version>=3) {
        config(&w,s,0x41edc,0x78,8);
        config(&w,s,0x41ee4,0x80,8);
        config(&w,s,0x41ef0,0x88,4);
    }
    config(&w,s,0x41f00,0,1);
    store(&w,0x22208,0x10678,8,s->extra);
    store(&w,0x1d754,0x104b0,8,run->input.log.arena);
    if (w.progress) w.progress(w.progress_context,TXM_REQUEST_RETURN,TXM_LOG_BYTES/0x4000);
    store(&w,0x1d7dc,0x104b0,8,run->input.log.arena+TXM_LOG_BYTES);
    store(&w,0x1d7ec,0x5cc28,4,TXM_LOG_BYTES);
    store(&w,0x1ccb4,0x10440,8,log->base);
    store(&w,0x1ccb4,0x10448,8,log->capacity);
    store(&w,0x1ccbc,0x10450,8,log->length);
    message(&w,1);
    store(&w,0x207cc,0x1042c,1,log->dit);
    if (log->dit) message(&w,2);
    store(&w,0x4181c,0x10458,8,log->dt);
    store(&w,0x4181c,0x10460,8,log->dt_length);
    store(&w,0x20dd4,0x10468,1,log->dt_ready);
    message(&w,log->completed);
    store(&w,0x18458,0x10670,8,log->bootargs);
    if (w.progress) w.progress(w.progress_context,TXM_REQUEST_RETURN,s->table_bytes/0x4000);
    store(&w,0x1d7dc,0x104b0,8,log->cursor);
    store(&w,0x1d7ec,0x5cc28,4,log->allocated);
    store(&w,0x18b9c,0x10438,8,s->table);
    store(&w,0x18ba0,0x10430,4,s->entries);
    out->cold_writes=out->writes;
    out->stop=s->stop;
    return out->status;
}

int txm_monitor_global_metadata(txm_global_stream *stream,const txm_startup_metadata *metadata) {
    if (!stream || !stream->out || !metadata) return -1;
    writer w=*stream;
    txm_global_image *out=w.out;
    if (out->status || out->stop!=0x20894 || out->metadata_writes) return -1;
    const txm_boot_range *range=&metadata->range;
    /* First clear both pairs, then publish the links. The halfword and
     * single byte are separate retired stores even when already zero. */
    for (unsigned i=0;i<4;i++) store(&w,0x1cf44+(i/2)*4,0x104c0+i*8,8,0);
    store(&w,0x1cf54,0x5cb90,8,range->backing);
    store(&w,0x1cf5c,0x104e0,8,range->initial[4]);
    store(&w,0x1cf60,0x104c8,2,0);
    store(&w,0x1cf64,0x104ca,1,0);
    store(&w,0x1cf70,0x104c0,8,range->initial[0]);
    out->metadata_writes=out->writes-out->cold_writes;
    return out->status;
}

void txm_monitor_global_counter(txm_global_stream *w,uint32_t value) {
    if (w->progress) w->progress(w->progress_context,TXM_REQUEST_RETURN,1);
    store(w,0x222b4,0x5cc30,4,value);
    w->out->account_writes=w->out->writes-w->out->cold_writes-w->out->metadata_writes;
}

int txm_monitor_global_finish(txm_global_stream *stream,const txm_startup_path *path,
                              const txm_account_result *account) {
    if (!stream || !stream->out || !path || !path->attempted) return -1;
    txm_global_image *out=stream->out;
    if (out->status || !out->metadata_writes) return -1;
    out->stop=path->metadata.lookup.stop;
    if (path->status) return out->status;
    const txm_boot_range *range=&path->metadata.range;
    if (out->stop!=0x1cf9c) return out->status=-3;
    if (!account || account->status) return out->status;
    if (account->stop!=0x1cfa0 || account->extent.requests!=range->rounded/0x4000 ||
        out->account_writes!=account->extent.requests ||
        account->extent.accounted!=account->initial+(uint32_t)range->rounded)
        return out->status=-4;
    out->stop=account->stop;
    return out->status;
}
