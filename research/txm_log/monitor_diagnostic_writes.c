#include "monitor_diagnostic_writes.h"
#include <string.h>

typedef struct {
    txm_diagnostic_writes *out;
    txm_diagnostic_observer observe;
    void *context;
} writer;

static void emit(writer *w,uint32_t pc,uint32_t off,unsigned n,uint64_t value) {
    w->out->writes++;
    w->out->bytes_stored+=n;
    if (w->observe) w->observe(w->context,pc,off,n,value);
}

static void message(writer *w) {
    txm_log_state *s=&w->out->log;
    emit(w,0x1cd64,0x5c364,4,++s->tickets);
    emit(w,0x1cdf8,0x5c368,4,++s->completed);
}

int txm_monitor_diagnostic_writes(const txm_log_state *cold,const txm_model_result *model,
                                  const txm_model_layout *layout,txm_diagnostic_observer observe,
                                  void *context,txm_diagnostic_writes *out) {
    if (!out) return -1;
    *out=(txm_diagnostic_writes){0};
    if (!cold || !model || !layout || !cold->dt_ready || !cold->dt ||
        !cold->base || cold->capacity<TXM_LOG_BYTES || cold->tickets!=cold->completed ||
        model->stop!=0x1b258 || (model->identity!=1 && model->identity!=2) ||
        (!model->found && model->identity!=1) ||
        layout->stop!=0x1b324 || layout->count!=64 ||
        layout->branch!=(model->identity==1 ? 0x1b2a4u : 0x1b290u) ||
        !layout->related_link || layout->table_link-layout->related_link!=0xe0)
        return out->status=-1;
    out->log=*cold;
    writer w={out,observe,context};
    /* Missing-model logging is inside the lookup, before the identity
     * store; the resolved-identity message follows that store. */
    if (!model->found) message(&w);
    out->identity=model->identity;
    out->identity_written=1;
    emit(&w,0x1b240,0x1042d,1,out->identity);
    message(&w);
    for (unsigned i=0;i<64;i+=8) {
        uint64_t value=0;
        for (unsigned j=0;j<8;j++) value|=(uint64_t)layout->bytes[i+j]<<(8*j);
        memcpy(out->bytes+i,layout->bytes+i,8);
        memset(out->table_written+i,1,8);
        out->table_bytes+=8;
        emit(&w,i<32 ? 0x1b308 : 0x1b310,0x10550+i,8,value);
    }
    out->table_link=layout->table_link;
    out->table_link_written=1;
    out->link_writes++;
    emit(&w,0x1b318,0x10590,8,out->table_link);
    out->related_link=layout->related_link;
    out->related_link_written=1;
    out->link_writes++;
    emit(&w,0x1b320,0x105a0,8,out->related_link);
    out->stop=0x1b324;
    return 0;
}
