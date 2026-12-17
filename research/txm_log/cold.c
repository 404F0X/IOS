/* 21G101 TXM cold diagnostic entry, through publication of the first
 * array of eight-byte elements. Synchronous, single caller. */
#include "cold.h"
#include <string.h>

_Static_assert(offsetof(txm_cold_input,config)==0x68,"descriptor");
_Static_assert(offsetof(txm_cold_input,extra)==0x60,"extra");

static uint64_t u64(const uint8_t *p) {
    uint64_t x;
    memcpy(&x,p,8);
    return x;
}
static uint32_t u32(const uint8_t *p) {
    uint32_t x;
    memcpy(&x,p,4);
    return x;
}
static int finish(txm_cold_state *s,uint32_t stop,uint64_t arg) {
    s->stop=stop;
    s->diagnostic=arg;
    return 0;
}

static void import_config(uint8_t *to,const uint8_t *from) {
    /* 41e30 copies selected members. Four-byte fields have real padding. */
    memcpy(to+8,from+8,0x50);
    memcpy(to+0x58,from+0x58,4);
    memcpy(to+0x60,from+0x60,0x14);
    if (u32(from)>=3) memcpy(to+0x78,from+0x78,0x14);
    to[0]=1;
}

int txm_cold_resolve(txm_cold_state *s,txm_read_scalar read,void *ctx,uint64_t address,
                     uint64_t *va) {
    /* 42218 only needs the row count pointer and row array pointer. */
    if (!s || !read || !va || s->query_count>=2) return -1;
    uint64_t count;
    unsigned n=s->query_count++;
    s->queries[n]=address;
    if (!read(ctx,u64(s->config+8),4,&count)) return -1;
    uint64_t row=u64(s->config+16);
    for (uint64_t i=0;i<count;i++,row+=24) {
        uint64_t start,pages,base;
        if (!read(ctx,row,8,&start)) return -1;
        if (start>address) continue;
        if (!read(ctx,row+16,4,&pages)) return -1;
        if (start+(pages<<14)<=address) continue;
        if (!read(ctx,row+8,8,&base)) return -1;
        *va=base+(address-start);
        s->results[n]=*va;
        return *va ? 0 : 4;
    }
    return 4;
}

int txm_cold_start(txm_cold_state *s,const txm_cold_input *in,txm_read_scalar read,
                   void *ctx,unsigned char buf[TXM_LOG_BYTES],
                   unsigned char *table,size_t room) {
    s->page_count=s->query_count=s->table_bytes=0;
    s->detail=0;
    if (s->started) return finish(s,0x20bdc,0x10);
    import_config(s->config,in->config);
    s->extra=in->extra;
    txm_log_services svc={0};
    txm_log_trace log_trace;
    if (!s->log.cursor && !s->log.base && !txm_log_range_error(in->log.arena,TXM_LOG_BYTES)) {
        int status=txm_cold_resolve(s,read,ctx,in->log.arena,&svc.log_va);
        if (status<0) return -1;
        svc.resolve_status=(uint32_t)status;
    }
    int rc=txm_log_start(&s->log,&in->log,&svc,buf,&log_trace);
    if (rc) return rc;
    s->page_count=log_trace.page_count;
    memcpy(s->pages,log_trace.pages,s->page_count*sizeof(uint64_t));
    if (log_trace.stop!=0x207f0) {
        s->detail=svc.resolve_status;
        return finish(s,log_trace.stop,log_trace.diagnostic);
    }

    const uint32_t list_count=(uint32_t)in->log.reserved[1];
    const uint32_t count=(uint32_t)(in->log.reserved[1]>>32);
    if (list_count) {
        /* Retain the list consumer as a distinct boundary. */
        return finish(s,0x20808,0);
    }
    return txm_cold_table(s,read,ctx,count,table,room);
}

int txm_cold_allocate(txm_cold_state *s,txm_read_scalar read,void *ctx,uint32_t bytes,
                      unsigned char *storage,size_t room,uint64_t *out) {
    if (!storage || !out || room<bytes || !bytes || (bytes&0x3fff) ||
        bytes/0x4000>34 || s->page_count>34-bytes/0x4000 || s->query_count>=2) return -2;
    *out=0;
    uint64_t p=s->log.cursor,va=0;
    int rc=txm_log_range_error(p,bytes);
    if (rc) return finish(s,0x20bdc,rc);
    for (uint32_t i=0;i<bytes;i+=0x4000)
        s->pages[s->page_count++]=p+i;
    rc=txm_cold_resolve(s,read,ctx,p,&va);
    if (rc<0) return -1;
    if (rc) {
        s->detail=(uint64_t)rc;
        return finish(s,0x20bdc,0xf2);
    }
    rc=txm_log_range_error(va,bytes);
    if (rc) return finish(s,0x20bdc,rc);
    memset(storage,0,bytes);
    s->log.cursor+=bytes;
    s->log.allocated+=bytes;
    *out=va;
    return 0;
}

int txm_cold_table(txm_cold_state *s,txm_read_scalar read,void *ctx,uint32_t count,
                   unsigned char *table,size_t room) {
    if (s->table) return finish(s,0x209b4,0x8092);
    if (!count || count>=0x10000) return finish(s,0x20bdc,count?0x14:0x13);
    const uint32_t bytes=(count*8u+0x3fffu)&~0x3fffu;
    uint64_t va;
    int rc=txm_cold_allocate(s,read,ctx,bytes,table,room,&va);
    if (rc || !va) return rc;
    s->table_bytes=bytes;
    s->table=va;
    s->entries=count;
    return finish(s,0x20894,0);
}
