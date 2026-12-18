#ifndef TXM_BOOT_RANGE_H
#define TXM_BOOT_RANGE_H
#include "cold.h"
typedef struct {
    uint64_t initial[5], backing, physical, bytes, rounded, property_offset;
} txm_boot_range;
int txm_boot_range_read(const txm_cold_state *,uint64_t,const unsigned char *,
                        size_t,txm_boot_range *);
typedef struct {
    uint64_t base, capacity, length;
    uint32_t accounted, requests;
} txm_boot_extent;
typedef int (*txm_page_request)(void *,uint64_t,uint64_t,uint64_t,uint64_t);
int txm_boot_extent_prepare(txm_cold_state *,const txm_boot_range *,txm_read_scalar,
                            txm_page_request,void *,txm_boot_extent *);
typedef void (*txm_counter_observe)(void *,uint32_t);
int txm_boot_extent_progress(txm_cold_state *,const txm_boot_range *,txm_read_scalar,
                             txm_page_request,void *,txm_boot_extent *,txm_counter_observe,void *);
/* Interpret an existing loader input only through the first directory item. */
int txm_boot_index_start(txm_cold_state *,const txm_boot_extent *,txm_read_scalar,void *);
#endif
