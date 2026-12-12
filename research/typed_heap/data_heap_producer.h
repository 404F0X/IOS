#ifndef TYPED_DATA_HEAP_PRODUCER_H
#define TYPED_DATA_HEAP_PRODUCER_H
#include "../vm_bootstrap/early_map_zone.h"
typedef struct {
 early_map_zone_result constructor;
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,zone,stats,thread;
 unsigned status,returned;
} typed_data_heap_producer_result;
/* Actual zone_init permanent-zone call block8731B5C and permanent allocator
 *8085140. This upstream producer supplies no heap zone IDs or page inventory.
 * Existing same-Bus reserved defaults and startup stats must precede it.
 * Callback authentication uses the inherited explicit software domain, or
 * remains strict at808A974. Native boot order/kernel_map remain dependencies. */
int typed_data_heap_producer_reference(const mapper_bus*,mapper_word entry,
 const mapper_word registers[31],mapper_word sp,mapper_word return_pc,
 const early_map_zone_pauth*,unsigned profile,service_table_invoke_fn,void*,
 typed_data_heap_producer_result*);
/* Existing semantic zone_va_select / SHA256/HMAC-DRBG result layout. */
typedef struct {
 mapper_word runs,pages,guards,mask,lead,bytes,random_calls,counter;
 mapper_word samples[64];unsigned char key[32],value[32];
} typed_data_heap_va_result;
typedef struct {
 typed_data_heap_producer_result execution;
 typed_data_heap_va_result placement;
 mapper_word first,submap,kma,context,sp,prefix_accesses;
} typed_data_heap_expand_result;
/* Actual pending808534C expander ABI. Own context/ticket prefix is PC-aware;
 * existing independent permanent_va computes DRBG/guard placement semantics.
 * Compare crypto at persistent-state boundaries, not inner access beats. */
int typed_data_heap_expand_reference(const mapper_bus*,const mapper_word x[31],
 mapper_word sp,mapper_word return_pc,unsigned profile,service_table_invoke_fn,
 void*,typed_data_heap_expand_result*);
#endif

