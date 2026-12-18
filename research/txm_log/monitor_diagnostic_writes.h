#ifndef TXM_MONITOR_DIAGNOSTIC_WRITES_H
#define TXM_MONITOR_DIAGNOSTIC_WRITES_H
#include "model_layout.h"

/* Ordinary diagnostic branch only: cold output -> 1b23c -> 1b324.
 * Observer addresses and PCs are image offsets; values stay in memory.
 * Vector stores are exposed as ordered 8-byte lanes at the same PC. */
typedef void (*txm_diagnostic_observer)(void *,uint32_t pc,uint32_t offset,
                                        unsigned width,uint64_t value);
typedef struct {
    txm_log_state log;
    uint64_t table_link,related_link;
    uint32_t writes,bytes_stored,table_bytes,link_writes,stop;
    int status;
    uint8_t identity,identity_written,table_written[64],bytes[64];
    uint8_t table_link_written,related_link_written;
} txm_diagnostic_writes;

/* Inputs are the unchanged cold log and the existing completed model and
 * layout results. No logging text, tree bytes or later calls are consumed.
 * NULL observer is permitted. Invalid inputs produce no observations. */
int txm_monitor_diagnostic_writes(const txm_log_state *,const txm_model_result *,
                                  const txm_model_layout *,txm_diagnostic_observer,
                                  void *,txm_diagnostic_writes *);
#endif
