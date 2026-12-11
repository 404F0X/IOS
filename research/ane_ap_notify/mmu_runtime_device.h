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

#endif
