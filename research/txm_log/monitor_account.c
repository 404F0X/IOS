#include "monitor_account.h"

typedef struct {
    vm_monitor_read read;
    void *memory;
    txm_account_observe observe;
    void *observer;
    txm_account_result *result;
} accounting;

static int scalar(void *opaque,uint64_t a,unsigned n,uint64_t *v) {
    accounting *b=opaque;
    *v=0;
    if (n>8 || !b->read(b->memory,a,v,n)) {
        b->result->missing=a;
        b->result->width=n;
        return 0;
    }
    b->result->row_reads++;
    return 1;
}

static int note(void *opaque,uint64_t p,uint64_t a,uint64_t b,uint64_t c) {
    accounting *reader=opaque;
    if (reader->observe)
        reader->observe(reader->observer,p,a,b,c,reader->result->extent.accounted);
    return 1; /* accepted into the trace; no monitor operation */
}

int txm_monitor_account(const txm_cold_state *state,const txm_startup_metadata *meta,
                        uint64_t image,vm_monitor_read read,void *memory,
                        txm_account_observe observer,void *context,txm_account_result *r) {
    return txm_monitor_account_progress(state,meta,image,read,memory,observer,context,r,NULL,NULL);
}

int txm_monitor_account_progress(const txm_cold_state *state,const txm_startup_metadata *meta,
                                 uint64_t image,vm_monitor_read read,void *memory,
                                 txm_account_observe observer,void *context,txm_account_result *r,
                                 txm_counter_observe changed,void *sink) {
    if (!r) return -1;
    *r=(txm_account_result){.status=-1};
    if (!state || !meta || !read || state->stop!=0x20894 || meta->lookup.stop!=0x1cf9c ||
        image>UINT64_MAX-0x5cc34) return -1;
    r->stop=meta->lookup.stop;
    if (!read(memory,image+0x5cc30,&r->initial,4)) {
        r->missing=image+0x5cc30;
        r->width=4;
        return r->status=1;
    }
    r->extent.accounted=r->initial;
    accounting reader={read,memory,observer,context,r};
    txm_cold_state local=*state;
    r->status=txm_boot_extent_progress(&local,&meta->range,scalar,note,&reader,&r->extent,changed,sink);
    if (!r->status) r->stop=0x1cfa0;
    return r->status;
}
