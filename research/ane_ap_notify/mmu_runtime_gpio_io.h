#ifndef ANE_MMU_RUNTIME_GPIO_IO_H
#define ANE_MMU_RUNTIME_GPIO_IO_H
#include "mmu_runtime_device_mapper.h"

typedef struct {
    mapper_word value,stop,missing,width,reads,writes;
    unsigned status,returned;
} gpio_io_result;
/* Original88D8 getter /8938 setter function ABI. The same Bus supplies
 * object fields, index validation and Device accesses; missing inputs retain
 * the original fault PC and all preceding effects. */
int runtime_gpio_io_reference(const mapper_bus *,mapper_word entry,
    mapper_word object,mapper_word index,mapper_word value,
    mapper_word return_pc,gpio_io_result *);
#endif
