#ifndef VM_MONITOR_IMAGE_CATALOG_H
#define VM_MONITOR_IMAGE_CATALOG_H

#include <stddef.h>
#include <stdint.h>

/* Offline diagnostic reader only. Return 1 for a complete read, 0 for a hole.
 * No target memory, CPU state, page tables or firmware are modified. */
typedef int (*vm_monitor_read)(void *, uint64_t, void *, size_t);
enum vm_monitor_status {
    VM_MONITOR_OK = 0, VM_MONITOR_UNREADABLE = 1,
    VM_MONITOR_BAD_DEBUG = 2, VM_MONITOR_BAD_IMAGE = 3
};
enum vm_monitor_fields { VM_MONITOR_UUID = 1, VM_MONITOR_SOURCE_VERSION = 2 };
struct vm_monitor_image {
    uint64_t header, unslid_base, unslid_top, slide, slid_base, slid_top;
    uint64_t source_version, commands, command_bytes, fields;
    uint8_t uuid[16];
};
struct vm_monitor_catalog {
    uint64_t debug_header, version, count, bootkc_header, optional_debug;
    uint64_t failed_address, failed_width;
    struct vm_monitor_image images[2]; /* SPTM, TXM; BootKC link is retained. */
};

/* args is the existing AP SPTMArgs carrier; follows its +0x60 publication.
 * A failure leaves a partial diagnostic and the failing read location.
 * source_version is raw LC_SOURCE_VERSION A:24.B:10.C:10.D:10.E:10,
 * distinct from the restore-build provenance (e.g. 21G101). */
int vm_monitor_image_catalog(vm_monitor_read read, void *context, uint64_t args,
                             struct vm_monitor_catalog *catalog);
/* Direct SPTM producer, before the AP Args object exists. */
int vm_monitor_debug_catalog(vm_monitor_read read, void *context, uint64_t debug_header,
                             struct vm_monitor_catalog *catalog);
#endif
