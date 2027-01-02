#ifndef APFS_VOLUME_H
#define APFS_VOLUME_H
#include "apfs_query.h"

/* A7CBEAC initializes an APSB in X0 and returns to X30. */
int apfs_volume_header_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A7CB8F0 through publication of the header and container at A7CBA98.
 * X0 points at the volume object, whose +0x38 supplies the APSB. */
int apfs_volume_construct_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* Continue the constructor's live frame from A7CBA98 to A7CBD9C. */
int apfs_volume_locks_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
/* A7CB8F0 through lock initialization on a single bus. */
int apfs_volume_start_reference(const mapper_bus *,mapper_word x[31],mapper_word *sp,
    const upl_context_free_cpu *,apfs_query_result *);
#endif
