#ifndef MONITOR_PLATFORM_CLOCK_H
#define MONITOR_PLATFORM_CLOCK_H
#include "pmap_bootstrap_pe_clock.h"
#include "../ane_ap_notify/mmu_runtime_service_table.h"

typedef struct {
    vm_boot_pe_clock_result clock;
    uint64_t stop, missing, width;
    unsigned status, returned, required_property;
} monitor_platform_clock_result;

/* Reuse the existing clock parser. Before its /cpus lookup, preserve the
 * actual SecureDTLookupEntry helper's first ordinary runtime-input read.
 * A missing helper input retains the already published SoC/default clocks.
 */
int vm_monitor_platform_clock(const unsigned char *, size_t, uint64_t,
    unsigned, uint64_t, unsigned char *, unsigned char *, const mapper_bus *,
    monitor_platform_clock_result *);
#endif
