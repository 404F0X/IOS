#ifndef PMAP_BOOTSTRAP_PE_CLOCK_H
#define PMAP_BOOTSTRAP_PE_CLOCK_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t arm_io;
    uint64_t last_running_cpu;
    uint64_t running_cpus;
    uint64_t last_running_reg;
} vm_boot_pe_clock_result;

/* clock: the caller's 0xc8-byte gPEClockFrequencyInfo.
 * soc: the caller's 0x40 bytes at 21G93 gStartingP (K+ABF8468), including
 * gPESoCDeviceType (+0x10), its 32-byte buffer (+0x18), and base (+0x38).
 * Guest pointers are derived from tree_address and soc_address.
 * Returns 1 after clock publication, 0 for the real early-return path,
 * or a negative value for a malformed/unbacked ordinary DT input. */
int vm_boot_pe_clock(const unsigned char *tree, size_t bytes,
                     uint64_t tree_address, unsigned initialized,
                     uint64_t soc_address, unsigned char *soc,
                     unsigned char *clock, vm_boot_pe_clock_result *result);

#endif
