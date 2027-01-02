#ifndef VM_UPL_ABORT_PAGES_H
#define VM_UPL_ABORT_PAGES_H
#include "abort_context_cleanup.h"
typedef struct {
 upl_abort_context_cleanup_result prefix;
 upl_abort_page_setup_result setup;
 upl_abort_range_result page;
 upl_collapse_cleanup_result finish;
 service_table_call pending;
 mapper_word registers[31],reads,writes,actions,value,stop,missing,width,pages;
 unsigned status,returned,loop_entered;
} upl_abort_pages_result;
/* Same postallocator ABI as abort_context_cleanup; extends its actual
 * next-page boundary with real setup/lookup/page iterations and final flush.
 * No page/callee is supplied here; invoke must execute this Bus algorithms. */
int upl_abort_context_pages_reference(const mapper_bus*,const mapper_word[31],
 mapper_word sp,unsigned profile,service_table_invoke_fn,void*,upl_abort_pages_result*);
#endif
