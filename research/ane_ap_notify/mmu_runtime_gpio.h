#ifndef ANE_MMU_RUNTIME_GPIO_H
#define ANE_MMU_RUNTIME_GPIO_H
#include "mmu_runtime_device_mapper.h"
typedef struct {
    mapper_word value,config,stop,missing,width,daif,reads,writes,allocations;
    unsigned status,returned;
} gpio_result;
/* Real7C34 configuration continuation through7CA0 GPIO publication. The
 * mapper Bus owns current config, method/runtime heaps and object registry.
 * Executes the original literal loads/SIMD defaults, real940B4 allocation,
 * 8874 derived wrapper and shared2205C/base/registry constructor algorithms.
 * This is a nonstack function ABI; private caller/callee stack scratch is C
 * storage. Status1/2/3/4 retains preceding real writes at its strict boundary.
 */
int runtime_gpio_initialize(const mapper_bus *,mapper_word config,
    mapper_word daif,gpio_result *);
#endif
