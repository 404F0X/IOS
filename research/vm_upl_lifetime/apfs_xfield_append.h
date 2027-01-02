#ifndef APFS_XFIELD_APPEND_H
#define APFS_XFIELD_APPEND_H
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    service_table_call pending;
    mapper_word value, stop, missing, width, reads, writes, actions;
    unsigned status, returned;
} apfs_xfield_result;

/* 21G93, software profile 7. A8163B4 initializes the name table. A8163EC
 * and A81643C resume after allocation with X19=table and X20=name bytes.
 * A816844 accepts type 4, flags 2, in the preallocated empty table, or
 * type 8, flags 0x20 and 40 bytes below. Allocation requests execute the real
 * IOMalloc/kalloc dependency prefix. Profile 15 also consumes a stocked
 * zone cache and accounts the requested I/O bytes before returning X0
 * at the allocation continuation.
 *
 * A816844: original x0..x4 (table, 8, 0x20, source, 40).
 * A816960: raw descriptor allocation in x0; live outer x19=40, x20=source,
 * x21=table, x22=0x20, x23=8, x25=16, x26=0, x27=4.
 * A816B38: raw data allocation in x0; x19=40, x20=table, x22=0x20,
 * x23=8, x25=40, x26=0. This independent C continuation ABI explicitly
 * uses x24=the outer source pointer (the original machine restores x20
 * from its private saved frame instead). No private stack is modeled.
 * Success returns value 0 at A709750; unsupported paths stop strictly. */
int apfs_xfield_append_reference(const mapper_bus *, mapper_word entry,
    const mapper_word x[31], unsigned profile, apfs_xfield_result *);
#endif
