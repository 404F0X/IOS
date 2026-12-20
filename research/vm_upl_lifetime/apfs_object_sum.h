#ifndef APFS_OBJECT_SUM_H
#define APFS_OBJECT_SUM_H

#include "apfs_device.h"

/* Normal object storage checksum validation. The Bus supplies every memory
 * input; x/q/SP/NZCV are the complete caller-owned architectural frame.
 * An unavailable input stops at its instruction with the strict Bus status. */
int apfs_object_sum_reference(const mapper_bus *bus, mapper_word entry,
    mapper_word x[31], mapper_word *sp, mapper_word q[64], unsigned *nzcv,
    mapper_word end, apfs_query_result *result);

#endif
