/* Serial 21G101 diagnostic initialization. PCs are TXM image offsets.
 * Model the log producer and publishers only. External page services are
 * represented by their request addresses and supplied completion values. */
#include "start.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

_Static_assert(offsetof(txm_log_inputs,arena)==0x30,"arena");
_Static_assert(offsetof(txm_log_inputs,bootargs)==0x58,"bootargs");

int txm_log_publish(txm_log_state *s,unsigned char *buf,const char *text) {
    uint32_t slot = (s->tickets++) & 255u;
    int n = snprintf((char *)buf + TXM_SLOT_SIZE*slot, TXM_SLOT_SIZE,
                     "TXM [Log]: %s", text);
    if (n<0 || n>=TXM_SLOT_SIZE) return -1;
    s->completed++;
    return 0;
}

static int stop(txm_log_trace *t,uint32_t pc,uint64_t arg) {
    t->stop=pc;
    t->diagnostic=arg;
    return 0;
}

int txm_log_range_error(uint64_t addr,uint64_t size) {
    if (!addr) return 0x40;
    if (!size) return 0x41;
    if (addr>UINT64_MAX-size) return 0x42;
    if (addr&0x3fff) return 0xc0;
    return 0;
}

int txm_log_start(txm_log_state *s,const txm_log_inputs *in,const txm_log_services *svc,
                  unsigned char buf[TXM_LOG_BYTES],txm_log_trace *t) {
    *t=(txm_log_trace){0};
    if (s->cursor) return stop(t,0x209b4,0x8696);
    s->cursor=in->arena;
    if (s->base) return stop(t,0x209b4,0x8363);
    int rc=txm_log_range_error(s->cursor,TXM_LOG_BYTES);
    if (rc) return stop(t,0x20bdc,rc);

    for (unsigned i=0;i<TXM_LOG_BYTES/0x4000;i++)
        t->pages[t->page_count++]=s->cursor+i*0x4000;
    t->resolve_input=s->cursor;
    if (svc->resolve_status) return stop(t,0x20bdc,0xf2);
    rc=txm_log_range_error(svc->log_va,TXM_LOG_BYTES);
    if (rc) return stop(t,0x20bdc,rc);
    memset(buf,0,TXM_LOG_BYTES);
    s->cursor+=TXM_LOG_BYTES;
    s->allocated+=TXM_LOG_BYTES;
    s->base=svc->log_va;
    s->capacity=s->length=TXM_LOG_BYTES;

    char first[TXM_SLOT_SIZE];
    int n=snprintf(first,sizeof first,"setup logging: %u bytes (%u | %u)",
                   (unsigned)TXM_LOG_BYTES,(unsigned)TXM_SLOT_COUNT,(unsigned)TXM_SLOT_SIZE);
    if (n<0 || n>=TXM_SLOT_SIZE || txm_log_publish(s,buf,first)) return -1;
    s->dit=!!(in->features & UINT64_C(0xf000000000000));
    if (s->dit && txm_log_publish(s,buf,"system supports DIT feature")) return -1;

    /* 20d74 validates a rounded span but publishes the original byte count. */
    if (s->dt_ready) return stop(t,0x20bdc,0x11);
    uint64_t rounded=(in->dt_length+0x3fff)&~UINT64_C(0x3fff);
    if (rounded<in->dt_length) return stop(t,0x20bdc,0x43);
    rc=txm_log_range_error(in->dt,rounded);
    if (rc) return stop(t,0x20bdc,rc);
    s->dt=in->dt;
    s->dt_length=in->dt_length;
    s->dt_ready=1;
    if (txm_log_publish(s,buf,"setup device tree range")) return -1;
    if (s->bootargs) return stop(t,0x209b4,0x800c);
    s->bootargs=in->bootargs;
    return stop(t,0x207f0,0);
}
