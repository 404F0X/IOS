#ifndef VM_MONITOR_CARRIER_LAYOUT_H
#define VM_MONITOR_CARRIER_LAYOUT_H
#include <stddef.h>
#include <stdint.h>

struct monitor_carrier_layout {
    uint64_t required_size, consumed, revision, version, first_word;
    uint64_t command_offset, command_capacity, command_length;
    uint64_t boot_flags_offset, mem_actual_offset, boot_flags, mem_actual;
    uint64_t virt_base, phys_base, mem_size, top, devtree, devtree_size, machine_type;
    uint64_t video[6];
    uint64_t missing_offset, missing_width, available;
};
/* Source-wire decoder, not a native admission/compatibility check. Returns
 * 0 complete, 1 precise short field, 2 unsupported revision. No byte is added.
 * revision selects the pinned m1n1 geometry; version is returned unchanged. */
int vm_monitor_carrier_layout(const uint8_t *, size_t, struct monitor_carrier_layout *);

typedef int (*monitor_carrier_read)(void *, uint64_t, uint64_t, uint64_t *);
typedef int (*monitor_carrier_write)(void *, uint64_t, uint64_t, uint64_t);
struct monitor_carrier_copy {
    uint64_t stop, missing, width, reads, writes, store_bytes;
};
/* Data-only forward-vector path, after the existing bound checks/PAC entry.
 * Only source-read and retired destination-store beats are reproduced.
 * Returns 1 on the first unavailable read, 2 on a failed write, 3 outside
 * this bounded normal path, 0 after all requested stores. No CPU state,
 * absent memory, debug pointer, or successful return is fabricated. */
int vm_monitor_carrier_copy(monitor_carrier_read, monitor_carrier_write, void *,
                            uint64_t image_base, uint64_t source, uint64_t destination,
                            uint64_t requested, struct monitor_carrier_copy *);

/* Available when compiled with VM_MONITOR_XNU_BOOT_HEADER pointing to the
 * actual retained XNU arm64/boot.h. Returns size, offsets and its constants. */
void vm_monitor_carrier_xnu_layout(uint64_t out[13]);
#endif
