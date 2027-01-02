#ifndef VM_BOOTSTRAP_OBJECT_INITIALIZE_H
#define VM_BOOTSTRAP_OBJECT_INITIALIZE_H
#include "../vm_upl_lifetime/page_insert.h"
typedef struct {
 service_table_call pending;
 mapper_word stop,missing,width,reads,writes,actions;
 mapper_word object,size,packed_head,lock_state,group_count;
 unsigned status,returned,initialized;
} vm_object_initialize_result;
/*80E7350 _vm_object_allocate(size,object), or the actual87356AC bootstrap
 * tail after zone creation. The latter initializes the four static objects
 * and the cached/reaper queues; it does not create/publish vm_object_zone.
 * All declarations, vm_pages bounds, group state and attributes are Bus input.
 * profile1 declares serialized single-PE atomic execution.
 *80EEF7C is the actual association caller's inlined constructor: size is
 * incoming X22 and object is incoming X0. It stops before80EF0A8 with
 * initialized=1,returned=0. The inline memq/type/queue/atomic access order
 * differs from80E7350. Its reference-count diagnostic branch stays strict
 * at80EF264; no caller continuation executes through this entry. */
int vm_object_initialize_reference(const mapper_bus*,mapper_word entry,
 mapper_word size,mapper_word object,mapper_word return_pc,unsigned profile,
 service_table_invoke_fn,void*,vm_object_initialize_result*);
#endif
