#ifndef TXM_COLD_H
#define TXM_COLD_H
#include "start.h"
#include <stddef.h>

typedef struct {
    txm_log_inputs log;
    uint64_t extra;
    uint8_t config[0x90];
} txm_cold_input;

/* Read the region count and the referenced 24-byte rows on the caller's bus.
 * Only requests are recorded for the separate external page service. */
typedef int (*txm_read_scalar)(void *,uint64_t,unsigned,uint64_t *);
typedef struct {
    txm_log_state log;
    uint64_t extra, table, diagnostic, detail, pages[34], queries[2], results[2];
    uint32_t entries, stop, page_count, query_count, table_bytes;
    uint8_t started, config[0x90];
} txm_cold_state;

int txm_cold_resolve(txm_cold_state *,txm_read_scalar,void *,uint64_t,uint64_t *);

int txm_cold_start(txm_cold_state *, const txm_cold_input *, txm_read_scalar, void *,
                   unsigned char [TXM_LOG_BYTES], unsigned char *, size_t);
/* Reusable post-list allocation and publication. Trace storage is per stage. */
int txm_cold_allocate(txm_cold_state *,txm_read_scalar,void *,uint32_t,
                      unsigned char *,size_t,uint64_t *);
int txm_cold_table(txm_cold_state *,txm_read_scalar,void *,uint32_t,
                   unsigned char *,size_t);
#endif
