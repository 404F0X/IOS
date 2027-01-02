#ifndef TXM_MONITOR_FIRMWARE_H
#define TXM_MONITOR_FIRMWARE_H
#include "model_layout.h"
#include "../vm_bootstrap/monitor_tree.h"

typedef struct {
    txm_model_seed diagnostic;
    struct vm_monitor_tree_result file;
    txm_model_result model;
    txm_model_layout layout;
    uint64_t tree_reads,highest_exclusive;
    uint32_t initial_messages;
    int32_t status;
} txm_firmware_profile;

typedef struct {
    const unsigned char *source;
    size_t size;
    txm_firmware_profile *out;
} txm_firmware_sample;

/* Compare a second device lookup on the pre-diagnostic log copy. The
 * monitor backing is read only. Neither the actual ADT nor the boot input
 * nor the primary consumer can see the private template projection. */
int txm_firmware_diagnostic(const txm_monitor_options *,vm_monitor_read,void *,
                            const txm_firmware_sample *);
/* A sibling consumer can read the bounded projection before it is released. */
typedef void (*txm_projection_reader)(void *,const unsigned char *,size_t);
int txm_firmware_with_projection(const txm_monitor_options *,vm_monitor_read,void *,
                                 const txm_firmware_sample *,txm_projection_reader,void *);
#endif
