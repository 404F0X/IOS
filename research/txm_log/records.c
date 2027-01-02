/* 21G101 normal startup record construction. The 228d0 service owns
 * the interval between these fragments. Neither fragment implements it. */
#include "records.h"
#include <string.h>

_Static_assert(offsetof(txm_log_inputs,pad[1])==0x40,"record list pointer");

int txm_record_request(txm_cold_state *s,const txm_cold_input *in,uint32_t index,
                       txm_read_scalar read,void *ctx,txm_record_call *out) {
    uint32_t count=(uint32_t)in->log.reserved[1];
    if (index>=count) return -1;
    *out=(txm_record_call){.index=index,.count=count};
    uint64_t ptr;
    if (!read(ctx,in->log.pad[1]+8ull*index,8,&ptr)) return -1;
    int err=txm_log_range_error(ptr,TXM_RECORD_SIZE);
    if (err) {
        s->stop=0x20bdc;
        s->diagnostic=(uint64_t)err;
        return 0;
    }
    out->record=ptr;
    out->capacity=out->length=TXM_RECORD_SIZE;
    s->stop=0x2084c;
    return 0;
}

int txm_record_location(txm_cold_state *s,const txm_record_call *call,
                        txm_read_scalar read,void *ctx,uint64_t *location) {
    uint64_t lower,upper,count_at,rows_at,count;
    if (!s || !call || !read || !location || s->stop!=0x2084c ||
        call->capacity!=TXM_RECORD_SIZE || !s->config[0]) return -1;
    memcpy(&lower,s->config+0x28,8);
    memcpy(&upper,s->config+0x30,8);
    memcpy(&count_at,s->config+8,8);
    memcpy(&rows_at,s->config+16,8);
    uint64_t v=call->record;
    if (v<lower || v>=upper) return -2;
    if (!read(ctx,count_at,4,&count)) return -3;
    /* Reverse lookup at 41fc4 consumes the VA before the PA, whereas
     * cold allocation reads the same rows in the opposite direction. */
    for (uint64_t i=0;i<count;++i) {
        uint64_t row=rows_at+i*24,base,pages,physical;
        if (!read(ctx,row+8,8,&base)) return -3;
        if (base>v) continue;
        if (!read(ctx,row+16,4,&pages)) return -3;
        if (v>=base+(pages<<14)) continue;
        if (!read(ctx,row,8,&physical)) return -3;
        *location=physical+(v-base);
        if (txm_log_range_error(*location,TXM_RECORD_SIZE)) return -4;
        s->stop=0x22890;
        return 0;
    }
    return -5;
}

int txm_record_store(txm_cold_state *s,const txm_record_call *call,txm_read_scalar read,
                     void *ctx,unsigned char record[TXM_RECORD_SIZE],
                     unsigned char work[TXM_RECORD_SIZE]) {
    /* 20850 uses the saved X26, X24 and X25. The rest of this 16 KiB
     * object is caller-owned, including the 80 bytes after the cleared span. */
    s->page_count=s->query_count=0;
    memset(record+0x3c00,0,0x3b0);
    uint64_t va;
    int rc=txm_cold_allocate(s,read,ctx,TXM_RECORD_SIZE,work,TXM_RECORD_SIZE,&va);
    if (rc || !va) return rc;
    uint64_t size=TXM_RECORD_SIZE;
    memcpy(record+0x3c70,&size,8);
    memcpy(record+0x3c60,&va,8);
    memcpy(record+0x3c68,&size,8);
    record[0x3c7a]=(uint8_t)call->index;
    s->stop=call->index+1==call->count ? 0x2088c : 0x20820;
    return 0;
}
