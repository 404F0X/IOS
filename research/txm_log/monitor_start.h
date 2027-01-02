#ifndef TXM_MONITOR_START_H
#define TXM_MONITOR_START_H
#include "monitor_input.h"
#include "model_bus.h"
#include "records.h"
#include "../vm_bootstrap/monitor_regions.h"

typedef struct {
    uint64_t monitor, args, count_pa, rows_pa;
    uint64_t features, extra, list;
    uint32_t records, entries;
} txm_monitor_options;

enum txm_monitor_stage {
    TXM_MONITOR_REGIONS=1, TXM_MONITOR_INPUT, TXM_MONITOR_COLD, TXM_MONITOR_MODEL,
    TXM_MONITOR_RECORD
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

typedef struct {
    txm_record_call call;
    uint64_t physical;
    uint32_t kind, waiting_for_list;
} txm_monitor_pending;

/* The list lives in caller memory, separate from the monitor snapshot.
 * Only its first word is needed. At 22890 the request is pending, and
 * neither the external service nor a post-service store has executed. */
int txm_monitor_start_list(const txm_monitor_options *,vm_monitor_read,void *,
                           unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                           size_t table_capacity,txm_monitor_run *,
                           txm_read_scalar caller,void *,txm_monitor_pending *);

/* Snapshot just before the separate device diagnostic, so two consumers
 * can start from the same counters and backing without replaying startup. */
typedef struct {
    uint64_t image;
    txm_log_state state;
    unsigned char buffer[TXM_LOG_BYTES];
} txm_model_seed;
int txm_monitor_start_capture(const txm_monitor_options *,vm_monitor_read,void *,
                              unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                              size_t table_capacity,txm_monitor_run *,txm_read_scalar,
                              void *,txm_monitor_pending *,txm_model_seed *);

/* The normal ADT query resumes at the array return, before either model
 * diagnostic. Keep its log and caller's buffer at that return. The model
 * lookup on the saved runtime tree owns its own counters and log bytes. */
typedef struct {
    txm_startup_metadata metadata;
    int32_t status;
    uint32_t attempted;
    txm_model_seed runtime;
} txm_startup_path;
int txm_monitor_start_paths(const txm_monitor_options *,vm_monitor_read,void *,
                            unsigned char log[TXM_LOG_BYTES],unsigned char *table,
                            size_t table_capacity,txm_monitor_run *,txm_read_scalar,
                            void *,txm_monitor_pending *,txm_model_seed *,txm_startup_path *);
/* A private session may transfer the just-published fields into a separate
 * recipient. All consumers after the array return use this recipient. */
typedef int (*txm_cold_receive)(void *,const txm_monitor_run *,txm_cold_state *,
                               const txm_startup_metadata *);
enum txm_progress_event { TXM_REQUEST_RETURN=1, TXM_TREE_READ=2 };
typedef void (*txm_progress_observe)(void *,unsigned event,unsigned count);
typedef struct {
    txm_cold_receive receive;
    void *receiver;
    txm_cold_state *resumed;
    txm_progress_observe observe;
    void *observer;
} txm_start_transfer;
int txm_monitor_start_connected(const txm_monitor_options *,vm_monitor_read,void *,
                               unsigned char log[TXM_LOG_BYTES],unsigned char *,size_t,
                               txm_monitor_run *,txm_read_scalar,void *,txm_monitor_pending *,
                               txm_model_seed *,txm_startup_path *,const txm_start_transfer *);
#endif
