#ifndef TXM_MONITOR_GLOBALS_H
#define TXM_MONITOR_GLOBALS_H
#include "monitor_start.h"
#include "monitor_account.h"

/* Six disjoint windows, addressed by their 21G101 image offsets. Only
 * bytes actually written by this path may be consumed. No text buffers. */
enum { TXM_GLOBAL_BYTES=192+16+144+8+8+12 };
typedef struct {
    unsigned char bytes[TXM_GLOBAL_BYTES],written[TXM_GLOBAL_BYTES];
    uint32_t writes,bytes_stored,unique_bytes,cold_writes,metadata_writes,account_writes;
    uint32_t stop;
    int status;
} txm_global_image;
typedef void (*txm_global_observer)(void *,uint32_t pc,uint32_t offset,unsigned width,uint64_t value);

/* The initial zero-list startup and the named caller-side continuations
 * have separate counts. NULL for either continuation ends the projection
 * at the previous boundary. No firmware mapping is modified. */
int txm_monitor_globals(const txm_monitor_run *,const txm_startup_path *,
                        const txm_account_result *,txm_global_observer,void *,txm_global_image *);
int txm_monitor_global_read(const txm_global_image *,uint32_t,void *,size_t);

/* Materialize the fields consumed by the next cold-start fragments.
 * A missing byte stops the transfer without changing the destination.
 * Request history and non-imported configuration bytes are not inferred. */
typedef struct {
    uint32_t reads,bytes,missing,width;
    int status;
} txm_global_transfer;
int txm_monitor_global_resume(const txm_global_image *,txm_cold_state *,txm_global_transfer *);
typedef struct {
    txm_global_image *out;
    txm_global_observer observe;
    void *context;
    txm_progress_observe progress;
    void *progress_context;
} txm_global_stream;
int txm_monitor_global_cold(txm_global_stream *,const txm_monitor_run *);
int txm_monitor_global_metadata(txm_global_stream *,const txm_startup_metadata *);
void txm_monitor_global_counter(txm_global_stream *,uint32_t);
int txm_monitor_global_finish(txm_global_stream *,const txm_startup_path *,const txm_account_result *);
#endif
