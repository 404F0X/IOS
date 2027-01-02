#ifndef SPTM_CPU_CONSTRUCTOR_INPUT_H
#define SPTM_CPU_CONSTRUCTOR_INPUT_H
#include <stdint.h>
struct cpu_input_property {int32_t status;uint32_t size;uint64_t address;};
struct cpu_input_services {
    void *context;
    int (*read)(void *,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,const void *,uint64_t);
    int (*query)(void *,uint64_t,uint64_t,struct cpu_input_property *);
};
struct cpu_input_result {
    uint64_t stop_pc,diagnostic_pc,property,cpu,per_cpu_va,detail;
};
/* Actual89d5c prefix through89e48; next89e4c requires MPIDR_EL1. */
int sptm_cpu_constructor_input(const struct cpu_input_services *,uint64_t,
    uint32_t,struct cpu_input_result *);
/*75e14..75efc: consume the produced CPU field using an explicit selected-CPU
 *architecture binding; stop at the required TXM-ro query/diagnostic. */
int sptm_cpu_constructor_consume(const struct cpu_input_services *,uint64_t,
    uint64_t,struct cpu_input_result *);
#endif
