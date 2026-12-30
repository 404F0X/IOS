/* Independent scalar instruction cases for ordinary XNU buf_getblk.
 * APFS_BUF_INCORE_TRANSLATION is generated solely from executed KC words.
 * The initial cache object/queues are ordinary explicit software input. */
#include "apfs_buf_incore.h"
#define apfs_parent_reference apfs_buf_incore_reference
#define APFS_PARENT_TRANSLATION APFS_BUF_INCORE_TRANSLATION
#include "apfs_parent.c"
