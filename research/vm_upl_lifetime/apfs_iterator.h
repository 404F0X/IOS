#ifndef APFS_ITERATOR_H
#define APFS_ITERATOR_H
#include "apfs_device.h"
int apfs_iterator_reference(const mapper_bus *,mapper_word,mapper_word[31],
    mapper_word *,const upl_context_free_cpu *,apfs_query_result *);
#endif
