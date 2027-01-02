#ifndef VM_MONITOR_BOOT_ORIGIN_H
#define VM_MONITOR_BOOT_ORIGIN_H
#include "monitor_regions.h"

enum vm_monitor_origin_known {
    VM_ORIGIN_REGIONS = 1u << 0, VM_ORIGIN_DEBUG = 1u << 1,
    VM_ORIGIN_SPTM_HEADER = 1u << 2, VM_ORIGIN_COPY = 1u << 3,
    VM_ORIGIN_ARGS_TREE = 1u << 4, VM_ORIGIN_TREE = 1u << 5,
    VM_ORIGIN_CAPACITY = 1u << 6, VM_ORIGIN_TREE_MAPPING = 1u << 7,
    VM_ORIGIN_POINTER_MATCH = 1u << 8
};
enum vm_monitor_origin_gap {
    VM_ORIGIN_NO_GAP, VM_ORIGIN_REGION_GAP, VM_ORIGIN_DEBUG_LINK_GAP,
    VM_ORIGIN_DEBUG_GAP, VM_ORIGIN_HEADER_GAP, VM_ORIGIN_COPY_GAP,
    VM_ORIGIN_ARGS_TREE_GAP, VM_ORIGIN_TREE_GAP, VM_ORIGIN_CAPACITY_GAP,
    VM_ORIGIN_POINTER_GAP, VM_ORIGIN_MAPPING_GAP
};
typedef struct {
    uint64_t known, first_gap, missing, width, reads, bytes, region_count;
    uint64_t debug_header, sptm_header, copy_va, copy_pa;
    uint64_t args_tree_va, tree_va, tree_capacity, tree_pa;
    int status; /* 0 complete, 1 unreadable/unmapped, 2 inconsistent input. */
} vm_monitor_boot_origin_result;

/* Read-only 21G101/21G93 SPTM metadata receiver. args is this invocation's
 * publication.address (normal VA), not a decoded TXM entry object. DEBG's
 * 48-byte envelope is read, but no TXM-ro bytes or command line are consumed.
 * The private 1160-byte BootArgs copy is located from the SPTM header using
 * the retained firmware's ordinary ADR target: header - 0x4000 + 0x58258.
 * Only +96 (DT VA) and +104 (DT capacity) of that copy are read. Known bits
 * describe independent subitems; first_gap/missing/width preserve the first
 * actual failed dependency. Successful later reads never erase that gap. */
int vm_monitor_boot_origin(vm_monitor_read physical, void *context,
                           uint64_t count_pa, uint64_t rows_pa, uint64_t args,
                           vm_monitor_boot_origin_result *out);
#endif
