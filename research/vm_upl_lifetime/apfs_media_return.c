/* Continue the saved ordinary APFS device-information callback. */
#include "apfs_media_return.h"
#define apfs_parent_reference apfs_media_return_reference
#define APFS_PARENT_TRANSLATION APFS_MEDIA_RETURN_TRANSLATION
#include "apfs_parent.c"
