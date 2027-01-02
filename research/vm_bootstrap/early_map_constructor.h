#ifndef EARLY_MAP_CONSTRUCTOR_H
#define EARLY_MAP_CONSTRUCTOR_H
#include "early_map_zone.h"
typedef struct {
 early_map_zone_result zone;
 service_table_call pending;
 mapper_word value,stop,missing,width,reads,writes,actions,published_mask;
 unsigned status,returned;
} early_map_constructor_result;
/* Resume the actual saved ID16 808A8B8 frame. Finish ID16, execute original
 * ID17/18 constructors/callbacks, then stop at the first actual cram callee.
 * The original whole vm_map_init has not returned at that point. */
int vm_early_map_constructor_reference(const mapper_bus*,
 const mapper_word registers[31],mapper_word sp,
 const early_map_zone_pauth*,unsigned profile,
 service_table_invoke_fn,void*,early_map_constructor_result*);
#endif
