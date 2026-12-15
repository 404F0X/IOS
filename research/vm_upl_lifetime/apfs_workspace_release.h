#ifndef APFS_WORKSPACE_RELEASE_H
#define APFS_WORKSPACE_RELEASE_H
#include "apfs_query.h"

/* 21G93 A79E8DC on error, A79E92C after decoding a record at *x19.
 * Both return to A79E73C. Explicit caller ABI x21 = query workspace,
 * x27 = APFS charge counter, x28 = global handle base. The zone owns the
 * supplied block. CPU geometry is required for the actual bzero operation. */
int apfs_workspace_release_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],unsigned profile,const upl_context_free_cpu *,
    apfs_query_result *);
#endif
