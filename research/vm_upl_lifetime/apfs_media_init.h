#ifndef APFS_MEDIA_INIT_H
#define APFS_MEDIA_INIT_H
#include "apfs_device.h"
/* KC IOMedia::init, from A159AD0 to A159BFC after the field stores.
 * Unknown construction dependencies stop before the first external call. */
int apfs_media_init_reference(const mapper_bus *,mapper_word entry,
    mapper_word x[31],mapper_word *sp,mapper_word q[64],unsigned *nzcv,
    mapper_word end,apfs_query_result *);
#endif
