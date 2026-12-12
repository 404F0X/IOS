#ifndef ANE_DRIVER_RESOURCE_METACLASS_H
#define ANE_DRIVER_RESOURCE_METACLASS_H
#include "driver_resource_map.h"
/* Same strict Bus/PAuth/invoke ABI as resource factory. Accepted entries:
 * 8F0887C static initializer; 857D86C OSMetaClass base constructor;
 * 8F088A8 derived-vptr writer interior; 8F09054 MetaClass::alloc;
 * 857E6B4 preModLoad strict first-lock boundary. Full kernel VAs required.
 * Interior8F088A8 requires X0=the constructor receiver and its own live stack;
 * it does not certify omitted base registration/ExpansionData initialization.
 * Typed allocation executes the shared iomalloc_type front end on this Bus.
 */
int driver_resource_metaclass_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,driver_shared_resource_pauth_fn,
    driver_shared_resource_invoke_fn,void *,driver_resource_map_result *);
/* Factory/wrapper invokes are routed to the actual MetaClass::alloc algorithm;
 * other methods remain strict. No metaclass/vtable/object is synthesized. */
int driver_resource_metaclass_chain_reference(const mapper_bus *,mapper_word entry,
    const mapper_word registers[31],mapper_word sp,driver_shared_resource_pauth_fn,
    driver_shared_resource_invoke_fn,void *,driver_resource_map_result *);
#endif
