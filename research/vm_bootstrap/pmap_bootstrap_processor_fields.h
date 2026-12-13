#ifndef VM_PMAP_BOOTSTRAP_PROCESSOR_FIELDS_H
#define VM_PMAP_BOOTSTRAP_PROCESSOR_FIELDS_H

#include <stdint.h>

typedef uint64_t processor_fields_word;
typedef int (*processor_fields_read)(void *, uint64_t pc, uint64_t address,
                                     unsigned bytes, uint64_t *value);
typedef int (*processor_fields_write)(void *, uint64_t pc, uint64_t address,
                                      unsigned bytes, uint64_t value);
typedef struct {
    void *opaque;
    processor_fields_read read;
    processor_fields_write write;
} processor_fields_bus;

typedef struct {
    uint64_t x[31], sp, q[64], nzcv;
} processor_fields_frame;

typedef struct {
    uint64_t stop, missing, width, reads, writes;
    unsigned status;
} processor_fields_result;

/* Independent, ordinary component ABIs, not returns from either full caller:
 * 86FF440..86FF4B0: SP owns scratch storage, X23 is a selected CPU row's byte
 * offset. Actual instructions load topology_info.cpus and build processor_info
 * at SP+38. The pending IOPMGR callback at 86FF4B0 is outside this component.
 * 815CF14..815CF50: X20 points to that actor's produced processor_info, X22 to
 * its existing cpu_data. Copy cluster/cache fields and encode cpu_tpidr_el0.
 * Neither entry registers a CPU or changes architectural thread registers.
 * All other GPR/vector/NZCV/SP values survive exactly as the original slice.
 */
int vm_boot_processor_fields(const processor_fields_bus *, uint64_t entry,
                              processor_fields_frame *, processor_fields_result *);

#endif
