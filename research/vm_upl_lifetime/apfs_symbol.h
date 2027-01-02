#ifndef APFS_SYMBOL_H
#define APFS_SYMBOL_H
#include "apfs_device.h"
/* Explicit postallocation constructor/string/Hashed-writer components. */
int apfs_symbol_object_reference(const mapper_bus *,mapper_word entry,mapper_word[31],
    mapper_word *,const upl_context_free_cpu *,apfs_query_result *);
/* Real cached-symbol lookup, retain, and local registry-property entry.
 * Missing pool/SMR/registry inputs stop at their actual read instruction. */
int apfs_symbol_reference(const mapper_bus *,mapper_word entry,mapper_word[31],
    mapper_word *,const upl_context_free_cpu *,apfs_query_result *);
#endif
