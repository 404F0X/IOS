#ifndef TXM_MONITOR_INPUT_H
#define TXM_MONITOR_INPUT_H
#include "cold.h"
#include "../vm_bootstrap/monitor_image_catalog.h"

typedef struct {
    struct vm_monitor_catalog catalog;
    uint64_t count, selected, resolved, used_pages, command_length;
    uint64_t failed_address, failed_width;
} txm_monitor_report;

/* Offline adapter for this build's published monitor inventory. The caller
 * owns the fixture-specific list, count, feature and extra fields. */
int txm_monitor_input(txm_cold_input *,vm_monitor_read,void *,uint64_t monitor,
                      uint64_t args,txm_monitor_report *);
int txm_loader_input(txm_cold_input *,const unsigned char [0x188],
                     const unsigned char [736],const unsigned char [40],
                     const unsigned char [8],size_t *);
#endif
