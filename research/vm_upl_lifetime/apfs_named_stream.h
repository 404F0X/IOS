#ifndef APFS_NAMED_STREAM_H
#define APFS_NAMED_STREAM_H
#include "apfs_xfield_append.h"

/* 21G93 type8 insertion after an existing type4 name. A816844 takes native
 * arguments and consumes an explicit 64-byte kalloc cache element before
 * copying the name, freeing its old block and appending the source bytes.
 * A816B38 takes raw allocation X0, size X19=64, table X20.
 * The continuation explicitly preserves outer source in X24, tag in X23,
 * flags in X22 and count in X26. Original callee spills are ABI-private.
 * Same-Bus IOFree runs directly; unknown allocation/free dependencies stop. */
int apfs_named_stream_reference(const mapper_bus *,mapper_word entry,
    const mapper_word x[31],mapper_word sp,unsigned profile,apfs_xfield_result *);
#endif
