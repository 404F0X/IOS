#ifndef ANE_RUNTIME_CALLBACK_VECTOR_H
#define ANE_RUNTIME_CALLBACK_VECTOR_H
#include "mmu_runtime_device_mapper.h"
#include "mmu_runtime_heap.h"

enum {CALLBACK_VECTOR_DC_ZVA=8};
typedef struct {
    heap_result heap;
    mapper_word value,stop,missing,width,reads,writes,old_buffer,new_buffer;
    mapper_word old_capacity,new_capacity,count,allocations,frees;
    unsigned status,returned;
} callback_vector_result;
/* Same serialized, single-PE owner/CAS and boundary-tag heap algorithms as
 * the existing runtime heap. No addresses, callee returns, or writes are
 * imported. Status:0 returned,1 read,2 write,3 action,4 unsupported/diagnostic.
 * Only nonstack memory and X0/stop are modeled. Device writes use the caller's
 * strict bus. An optional DC_ZVA action must implement this Bus's actual
 * architectural zero operation; absent input stops at93588. */
int runtime_callback_vector_register(const mapper_bus *,mapper_word callback,
    mapper_word argument,mapper_word return_pc,callback_vector_result *);
int runtime_callback_vector_reserve(const mapper_bus *,mapper_word vector,
    mapper_word requested,mapper_word return_pc,callback_vector_result *);
#endif
