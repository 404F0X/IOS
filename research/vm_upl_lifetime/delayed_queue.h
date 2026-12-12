#ifndef VM_UPL_DELAYED_QUEUE_H
#define VM_UPL_DELAYED_QUEUE_H
#include "delayed_work.h"
typedef struct {
 upl_delayed_work_result queue;
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,available;
 unsigned status,returned,footprint_entered;
} upl_delayed_queue_result;
/* Full real queue method including its tail memorystatus check. Uses exactly
 * this Bus's thread/queue lock/counters/policy; no implicit policy defaults.
 * Profile1 is the existing serialized-single-PE transaction ABI. */
int upl_delayed_queue_reference(const mapper_bus*,const mapper_word[31],
 mapper_word sp,unsigned profile,service_table_invoke_fn,void*,
 upl_delayed_queue_result*);
/* Shared target848001C entry, also tail-called by vm_page_release. */
int upl_memorystatus_pages_update_reference(const mapper_bus*,mapper_word total,
 mapper_word return_pc,service_table_invoke_fn,void*,upl_delayed_queue_result*);
#endif
