#ifndef VM_PMAP_BOOTSTRAP_CPU_SELECTION_H
#define VM_PMAP_BOOTSTRAP_CPU_SELECTION_H
#include <stddef.h>
#include <stdint.h>

/* PE's two topology queries over a bounded, NUL-terminated ARM64 CommandLine. */
typedef struct {
    uint64_t mask;
    uint32_t limit, command_bytes, limit_present, mask_present;
} vm_boot_cpu_options;
int vm_boot_cpu_arguments(const unsigned char *, size_t, vm_boot_cpu_options *);
/* 1 for present, 0 for absent, -1 for an incomplete bounded command. */
int vm_boot_argument8(const unsigned char *, size_t, const char *, uint8_t *);
int vm_boot_argument32(const unsigned char *, size_t, const char *, uint32_t *);
int vm_boot_argument64(const unsigned char *, size_t, const char *, uint64_t *);

/* Ordinary DT row production only. No registration or service return occurs.
 * The cursor survives independent row calls; arrays retain their cold bytes. */
typedef struct {
    uint64_t cursor, mask;
    int64_t physical_to_logical[2], maximum_aff0[2];
    uint32_t children, visited, initialized, done, cpu_limit;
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

typedef struct {
    uint64_t search_cursor, arm_io, tpidr_el0, tpidrro_el0;
} vm_boot_topology_publication;

/* Publish chip revision and DT search position through 815C300.
 * Return 1 on success or -1 on invalid input. No boot CPU is required.
 * The two thread-register fields are untouched at this boundary. */
int vm_boot_topology_revision(const unsigned char *tree, size_t bytes,
                              uint64_t tree_address, unsigned char *info,
                              vm_boot_topology_publication *publication);

/* Initialized flat DT, cold-or-accumulated info, and the completed CPU rows.
 * Addresses in the publication are guest addresses. Stop before the epilogue. */
int vm_boot_topology_publish(const unsigned char *tree, size_t bytes,
                             uint64_t tree_address, unsigned char *info,
                             const unsigned char *cpu_rows,
                             vm_boot_topology_publication *publication);

int vm_boot_cpu_rows(const unsigned char *, size_t, unsigned char *, unsigned char *,
                     unsigned char *, unsigned, uint64_t, unsigned char *);
int vm_boot_master_cpu(const unsigned char *, const unsigned char *,
                       unsigned char *, unsigned char *);
#endif
