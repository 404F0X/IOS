#ifndef APFS_DEVICE_COUNT_H
#define APFS_DEVICE_COUNT_H
#include "apfs_device.h"

/* APFS caller interior ABI. The preceding geometry stage supplies X19's
 * wrapper, X21's descriptor, and the still-live APFS caller SP/X19..29.
 * _size at IOMedia+0xa8 and the live minor entry remain media inputs. */
#define APFS_DEVICE_COUNT_ENTRY UINT64_C(0xfffffe000a6fa780)
#define APFS_DEVICE_COUNT_END UINT64_C(0xfffffe000a6fa798)
#define APFS_DEVICE_MEDIA_SIZE_OFFSET 0xa8
#endif
