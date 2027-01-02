#ifndef ANE_MMU_RUNTIME_OBJECT_REGISTRY_H
#define ANE_MMU_RUNTIME_OBJECT_REGISTRY_H
#include "mmu_runtime_service_table.h"

enum { OBJECT_REGISTRY_SERIALIZED_SINGLE_PE=1 };
typedef struct {
    service_table_call pending;
    heap_result heap;
    mapper_word value,stop,missing,width,daif,reads,writes,actions;
    mapper_word allocations,method_allocations,runtime_allocations;
    mapper_word registry,parent_registry,node,name_length;
    unsigned status,returned;
} object_registry_result;

/* Real940B4/93AC8 method-heap allocation and9F4A0 runtime fallback. The
 * supplied Bus owns both heaps, mutex/current record and all boundary tags.
 * Serialized single-PE CAS is explicit; allocation values are computed.
 * status1/2/3/4 = missing read/write/action/unsupported original boundary.
 * This ABI predicts nonstack effects and X0, not a native CPU Frame. */
int runtime_object_registry_allocate(const mapper_bus *,mapper_word entry,
    mapper_word request,mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,object_registry_result *);

/* Actual2205C GPIO-base constructor,323C4 named base,32E04 registry,
 * or93CA8 aligned allocation (args[0]=alignment,args[1]=size). The aligned
 * entry computes its own method/runtime allocation and original header tag.
 * args[4] are the method's actual X0..X3. The GPIO wrapper8874 is separate.
 * Includes actual parent registry registration, bounded inline name copy,
 * default callback selection, vtable setter and5085D0 publication.
 * Optional registry lock/unlock hooks must execute via invoke; no function
 * pointer, successful return, heap header or backing is supplied by C.
 * Link this .c alone: checked heap implementation is reused with a private
 * export name. Ordinary reads/writes retain their original instruction PCs.
 */
int runtime_object_registry_reference(const mapper_bus *,mapper_word entry,
    const mapper_word arguments[4],mapper_word return_pc,mapper_word daif,
    unsigned execution_profile,service_table_invoke_fn,void *,object_registry_result *);
#endif
