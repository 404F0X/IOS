#ifndef TXM_RECORDS_H
#define TXM_RECORDS_H
#include "cold.h"

enum { TXM_RECORD_SIZE=0x4000 };
typedef struct {
    uint64_t record, capacity, length;
    uint32_t index, count;
} txm_record_call;

/* The two sides of the separate record service have distinct input ABIs. */
int txm_record_request(txm_cold_state *,const txm_cold_input *,uint32_t,
                       txm_read_scalar,void *,txm_record_call *);
/* The ordinary range-table path only, before the external record service. */
int txm_record_location(txm_cold_state *,const txm_record_call *,
                        txm_read_scalar,void *,uint64_t *);
int txm_record_store(txm_cold_state *,const txm_record_call *,txm_read_scalar,
                     void *,unsigned char [TXM_RECORD_SIZE],
                     unsigned char [TXM_RECORD_SIZE]);
#endif
