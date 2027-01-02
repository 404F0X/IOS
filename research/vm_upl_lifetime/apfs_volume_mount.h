#ifndef RECOVERED_APFS_VOLUME_MOUNT_H
#define RECOVERED_APFS_VOLUME_MOUNT_H
#include "apfs_release.h"

/* A780E94..A7811D0, X0=existing container, X20=mount, W21 bit 0 set,
 * X22=device (or zero for the container device), X27=caller credential.
 * X24 and X28 point into the option records. Profile
 * 7 uses the serialized single-PE, inactive-PAuth function ABI. The stop is
 * inside the mount caller, with volume at SP+358 and type number in value. */
int apfs_volume_mount_reference(const mapper_bus *,const mapper_word x[31],
    mapper_word sp,unsigned profile,apfs_release_result *out);
#endif
