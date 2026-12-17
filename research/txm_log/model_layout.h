#ifndef TXM_MODEL_LAYOUT_H
#define TXM_MODEL_LAYOUT_H
#include "monitor_start.h"

/* Private projection of the ordinary device-dependent constructor stores.
 * Count is in committed bytes. The two links exist only after both pairs. */
typedef struct {
    uint64_t source, table_link, related_link, missing;
    uint32_t branch, stop, width, count;
    unsigned char bytes[64];
} txm_model_layout;

/* 1 = unavailable bytes, 2 = unbound device path, 3 = different branch.
 * Nothing after the next helper call is projected. */
int txm_model_layout_read(const txm_model_result *,uint64_t image,
                          txm_command_read,void *,txm_model_layout *);
int txm_monitor_layout(const txm_monitor_options *,const txm_monitor_run *,
                       vm_monitor_read,void *,txm_model_layout *);
#endif
