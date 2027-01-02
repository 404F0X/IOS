/* New IOMedia feature-consumer slice, using the existing strict scalar
 * instruction semantics. The translation contains KC constants only. */
#define apfs_parent_reference apfs_media_features_reference
#define APFS_PARENT_TRANSLATION APFS_MEDIA_FEATURES_TRANSLATION
#include "apfs_parent.c"
