#ifndef VM_UPL_PAGE_GRAB_H
#define VM_UPL_PAGE_GRAB_H
#include "page_release.h"
typedef struct {
 service_table_call pending;
 vm_page_release_result unlock;
 mapper_word value,stop,missing,width,reads,writes,actions,thread;
 mapper_word percpu,free_head,page,physical,refill,color,stolen;
 unsigned status,returned,refilled,grabbed;
} vm_page_grab_result;
/* Local architecture request: operand is the real DMB ISHLD word. A
 * receiver must explicitly accept this operation; absent receiver is strict. */
enum {VM_PAGE_GRAB_DMB=11};
/* Target810C2F0 vm_page_grab_options(options). Caller enters without the
 * free queue mutex. Profile1 explicitly serializes single-PE LSE effects.
 * Current thread/percpu/hash/physical inventories are this Bus's inputs. */
int vm_page_grab_reference(const mapper_bus*,mapper_word options,
 mapper_word return_pc,unsigned profile,service_table_invoke_fn,void*,
 vm_page_grab_result*);
#endif
