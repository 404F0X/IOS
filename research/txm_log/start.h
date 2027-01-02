#ifndef TXM_LOG_START_H
#define TXM_LOG_START_H
#include <stdint.h>

enum { TXM_SLOT_COUNT=256, TXM_SLOT_SIZE=128, TXM_LOG_BYTES=TXM_SLOT_COUNT*TXM_SLOT_SIZE };
typedef struct {
    uint64_t reserved[2], dt, dt_length, features, unused, arena, pad[4], bootargs;
} txm_log_inputs;

typedef struct {
    uint64_t cursor, base, capacity, length, dt, dt_length, bootargs;
    uint32_t allocated, tickets, completed;
    uint8_t dit, dt_ready;
} txm_log_state;

/* Service results are supplied by the caller. Addresses are guest values.
 * The buffer is the host backing corresponding to the resolved log VA. */
typedef struct {
    uint64_t log_va;
    uint32_t resolve_status;
} txm_log_services;

typedef struct {
    uint64_t diagnostic, pages[2], resolve_input;
    uint32_t stop, page_count;
} txm_log_trace;

int txm_log_range_error(uint64_t addr,uint64_t size);
int txm_log_publish(txm_log_state *,unsigned char *buf,const char *text);
int txm_log_start(txm_log_state *, const txm_log_inputs *, const txm_log_services *,
                  unsigned char [TXM_LOG_BYTES], txm_log_trace *);
#endif
