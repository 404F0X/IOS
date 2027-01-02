/* Ordinary OSBoolean singleton initializer and its saved IOMedia consumer.
 * Reuse strict scalar instruction semantics; no allocator result is supplied. */
#define apfs_parent_reference apfs_boolean_reference
#define APFS_PARENT_TRANSLATION APFS_BOOLEAN_TRANSLATION
#include "apfs_parent.c"
