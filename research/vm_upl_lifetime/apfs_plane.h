#ifndef APFS_PLANE_H
#define APFS_PLANE_H
#include "apfs_query.h"

/* Independent software ABIs, not a joined successful registry allocation:
 * 861A2A0 / 85FDD6C: build five keys, withCString supplied by invoke; stop
 * 85FDE68 before object allocation. 85FE04C: explicit initialized plane in
 * X23, five explicit symbols in X19..22/X24; stop 85FE064 before lock call.
 * 861A2C8: explicit factory return X0; publish and stop 861A2D0. */
int apfs_plane_reference(const mapper_bus *,mapper_word entry,mapper_word x[31],
    mapper_word *sp,service_table_invoke_fn,void *,apfs_query_result *);
#endif
