#ifndef TXM_MONITOR_START_H
#define TXM_MONITOR_START_H
#include "monitor_input.h"
#include "model_bus.h"
#include "../vm_bootstrap/monitor_regions.h"

typedef struct {
    uint64_t monitor, args, count_pa, rows_pa;
    uint64_t features, extra, list;
    uint32_t records, entries;
} txm_monitor_options;

enum txm_monitor_stage {
    TXM_MONITOR_REGIONS=1, TXM_MONITOR_INPUT, TXM_MONITOR_COLD, TXM_MONITOR_MODEL
};
typedef struct {
    txm_cold_input input;
    txm_monitor_report inventory;
    txm_cold_state cold;
    txm_model_result model;
    uint64_t rows, reads, bytes, missing, width;
    uint32_t stage, memory_status;
    int32_t component_status;
} txm_monitor_run;

/* Read the producer's backing and reconstruct the consumer states in private
 * buffers. The model diagnostic is a separate component entry and is reached
 * only when cold.stop == 20894. No list, service or paging outcome is guessed.
 * A zero result requires checking the component stage and actual stop. */
int txm_monitor_start(const txm_monitor_options *,vm_monitor_read,void *,
                      unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                      size_t table_capacity,txm_monitor_run *);
#endif
