#ifndef TXM_MONITOR_ACCOUNT_H
#define TXM_MONITOR_ACCOUNT_H
#include "model_bus.h"
#include "../vm_bootstrap/monitor_image_catalog.h"

/* Requests are observations, not service callbacks. The final argument
 * is the caller's 32-bit counter immediately before the next update. */
typedef void (*txm_account_observe)(void *,uint64_t,uint64_t,uint64_t,uint64_t,uint32_t);
typedef struct {
    txm_boot_extent extent;
    uint64_t missing,width,row_reads;
    uint32_t initial,stop;
    int status;
} txm_account_result;

/* Independent caller-side projection from 1CF9C to 1CFA0. The original
 * cold trace is const. Only the counter and public region rows are read. */
int txm_monitor_account(const txm_cold_state *,const txm_startup_metadata *,uint64_t image,
                        vm_monitor_read,void *,txm_account_observe,void *,txm_account_result *);
int txm_monitor_account_progress(const txm_cold_state *,const txm_startup_metadata *,uint64_t,
                                 vm_monitor_read,void *,txm_account_observe,void *,
                                 txm_account_result *,txm_counter_observe,void *);
#endif
