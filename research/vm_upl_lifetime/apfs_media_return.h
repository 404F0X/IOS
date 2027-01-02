#ifndef APFS_MEDIA_RETURN_H
#define APFS_MEDIA_RETURN_H
#include "apfs_device.h"
/* Finite KC transcription. q contains two little-endian words per SIMD
 * register; nzcv is the low four-bit flag value. Missing input is strict. */
int apfs_media_return_reference(const mapper_bus *bus,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *result);
#endif
