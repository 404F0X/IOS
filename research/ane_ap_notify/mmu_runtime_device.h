#ifndef ANE_MMU_RUNTIME_DEVICE_H
#define ANE_MMU_RUNTIME_DEVICE_H

#include <stdint.h>

typedef uint64_t device_word;

/* Return 1 after a successful access, 0 when its input/backing is absent.
 * A failed access must have no side effects. Values are little-endian and
 * width is in bytes. The callbacks distinguish RAM from Device storage. */
typedef int (*device_read_fn)(void *opaque, device_word pc,
                              device_word address, unsigned width,
                              device_word *value);
typedef int (*device_write_fn)(void *opaque, device_word pc,
                               device_word address, unsigned width,
                               device_word value);

enum device_status {
    DEVICE_RETURNED = 0,
    DEVICE_MISSING_READ = 1,
    DEVICE_MISSING_WRITE = 2,
    DEVICE_ENTRY_FIELD_MISMATCH = 3,
    DEVICE_INVALID_ARGUMENT = 4
};

typedef struct {
    device_word registers[31];
    device_word stop, missing, missing_size;
    device_word reads, writes;
    unsigned status;
} device_result;

/* T8132 ANE: continue the retained99e68 Frame through99ed0 RET. The first
 * Device base is retained X8; all later bases/configuration come from X0's
 * current object, without caching Device readback. The entry's already-loaded
 * W9 is checked against object+20 by one provenance read at its original
 * producer PC99e64; this is an entry witness, not a replayed guest instruction.
 * Missing input preserves all preceding successful writes and reports its
 * exact PC/address/width. reads counts the witness and successful target reads.
 * On success stop is the original X30 (99db8 for the retained caller).
 * Stack and SIMD state are untouched by this leaf method. */
int runtime_device_reference(const device_word registers[31],
                             device_read_fn read, device_write_fn write,
                             void *opaque, device_result *result);

/* Resume the same leaf at a retained fault instruction, without repeating
 * its earlier accesses or the legacy entry witness. Supported entry PCs:
 * 99e68,99e70,99e74,99e78,99e7c,99e88,99e8c,99e90,99e94,99e9c,
 * 99ea0,99ea4,99ea8,99eb8,99ebc,99ec4,99ecc and99ed0(RET).
 * registers is the exact retained GPR bank; it may alias result->registers.
 * reads/writes report this continuation's successful accesses only. On
 * another fault, use its new stop/registers for a subsequent continuation.
 * Invalid entries return DEVICE_INVALID_ARGUMENT with no callback access.
 * RET requires only registers; read/write may be NULL for that entry. */
int runtime_device_resume_reference(device_word entry_pc,
                                    const device_word registers[31],
                                    device_read_fn read,
                                    device_write_fn write,
                                    void *opaque, device_result *result);

#endif
