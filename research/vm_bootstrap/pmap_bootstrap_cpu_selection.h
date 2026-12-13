#ifndef VM_PMAP_BOOTSTRAP_CPU_SELECTION_H
#define VM_PMAP_BOOTSTRAP_CPU_SELECTION_H
#include <stddef.h>
#include <stdint.h>

/* Ordinary DT row production only. No registration or service return occurs.
 * The cursor survives independent row calls; arrays retain their cold bytes. */
typedef struct {
    uint64_t cursor, mask;
    int64_t physical_to_logical[2], maximum_aff0[2];
    uint32_t children, visited, initialized, done;
} vm_boot_topology_cursor;

void vm_boot_topology_rows_begin(vm_boot_topology_cursor *, uint64_t mask,
                                 unsigned char offsets[16]);
/* 1: one row produced; 0: iteration complete; negative: malformed input. */
int vm_boot_topology_rows_next(const unsigned char *, size_t,
                               unsigned char *, unsigned char *, unsigned char *,
                               unsigned char *, vm_boot_topology_cursor *);
/* Write physical-cluster offsets; return the size of the AFF0 index space. */
unsigned vm_boot_topology_rows_offsets(const vm_boot_topology_cursor *,
                                      unsigned char offsets[16]);

int vm_boot_cpu_rows(const unsigned char *, size_t, unsigned char *, unsigned char *,
                     unsigned char *, unsigned, uint64_t, unsigned char *);
int vm_boot_master_cpu(const unsigned char *, const unsigned char *,
                       unsigned char *, unsigned char *);
#endif
