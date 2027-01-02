#ifndef VM_UPL_ABORT_PAGE_SETUP_H
#define VM_UPL_ABORT_PAGE_SETUP_H
#include "error_completion.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes;
 mapper_word registers[31],valid_register_mask;
 unsigned status,reached_boundary;
} upl_abort_page_setup_result;
/* Post-real-object-lock80FFFA8 (exclusive) /80FFFEC (shared), or real
 * next-page8100048 with range/work-count already established.
 * Consumes the caller's X19..X28 and saved frame on this Bus, updates actual
 * blocked state and offset bounds, then obtains a first-page dependency or
 * reaches per-page81000F0 / no-pages81003BC. No page lookup/free/wakeup value
 * is supplied. The register carrier guarantees only its declared mask. */
int upl_abort_page_setup_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,service_table_invoke_fn,void*,
 upl_abort_page_setup_result*);
#endif
