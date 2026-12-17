#ifndef APFS_DICTIONARY_H
#define APFS_DICTIONARY_H
#include "apfs_device.h"
/* Actual empty dictionary allocation/initialization and local property miss.
 * Runtime magazines, table publication, and iterator zone remain inputs. */
int apfs_dictionary_reference(const mapper_bus *,mapper_word,mapper_word[31],
    mapper_word *,const upl_context_free_cpu *,apfs_query_result *);
#endif
