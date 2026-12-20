#ifndef VM_MONITOR_CPU_PE_H
#define VM_MONITOR_CPU_PE_H
#include "monitor_boot_recipient.h"
#include "monitor_regions.h"
#include "pmap_bootstrap_cpu_selection.h"
#include "monitor_platform_clock.h"

/* Cold storage is separate from the caller's AP COPY and the published DT. */
typedef struct {
    unsigned char mode[4], platform[0xb0], dt[0x1c];
} vm_monitor_pe_globals;

typedef struct {
    vm_monitor_pe_globals cold;
    unsigned char pixels[32], lengths[32], guard[8], path[6], name[5];
    unsigned char cpu[0x430],literal[16];
} vm_monitor_pe_seed;

enum vm_monitor_pe_stage {
    VM_MONITOR_PE_INIT=1, VM_MONITOR_PE_LOOKUP, VM_MONITOR_PE_EXTENT, VM_MONITOR_PE_DONE,
    VM_MONITOR_PE_CLOCK, VM_MONITOR_PE_NAMES, VM_MONITOR_PE_CHOSEN, VM_MONITOR_PE_CONFIG,
    VM_MONITOR_PE_LIBSPTM
};

typedef struct {
    vm_monitor_pe_globals globals;
    uint64_t boot, tree, capacity, serialized, cpus, cpus_end;
    uint64_t tree_reads, tree_bytes, highest_tree_end, stop, missing, width;
    uint32_t stage, pe_events, lookup_events, extent_events;
    int status;
    unsigned char frame[0x80];
    unsigned char boot_cpu[0x430];
} vm_monitor_pe_result;

/* Optional in-process comparison of non-stack accesses. No backing is supplied
 * by this hook. The result also carries the lookup's private output pointer. */
typedef void (*vm_monitor_pe_observer)(void *,unsigned stage,unsigned write,
                                       uint64_t pc,uint64_t address,unsigned width,uint64_t value);
int vm_monitor_cpu_pe(vm_monitor_read,void *,uint64_t,uint64_t,
                      const vm_monitor_boot_recipient_result *,uint64_t serialized,
                      const vm_monitor_pe_seed *,vm_monitor_pe_observer,void *,
                      vm_monitor_pe_result *);

/* Resolve the CPU subtree anew against the caller's projected bytes. */
int vm_monitor_pe_projected_cpus(const vm_monitor_pe_result *,const vm_monitor_pe_seed *,
                                 const unsigned char *,size_t,uint64_t,vm_monitor_pe_result *);

typedef struct {
    vm_boot_topology_publication publication;
    unsigned char info[0x70];
    uint64_t missing,width;
    uint32_t revision;
    int status;
} vm_monitor_revision_result;

int vm_monitor_cpu_revision(vm_monitor_read,void *,uint64_t,uint64_t,
                            const vm_monitor_pe_result *,const unsigned char info[0x70],
                            vm_monitor_revision_result *);

typedef struct {
    unsigned char soc[0x40], clock[0xc8], keys[0x63];
} vm_monitor_identity_seed;

typedef struct {
    unsigned char debug[4], firmware[128], chip_id[8], memory_id[4];
    uint64_t node,events;
    unsigned written;
} vm_monitor_chosen;

typedef struct {
    uint64_t restored[8],sp,events;
    unsigned char mask[4],factor[4];
    unsigned parsed,found,root_lookup,fpga,returned;
} vm_monitor_pe_config;

typedef struct {
    unsigned char data[0x90],written[0x90];
    uint64_t events,source;
    unsigned published;
} vm_monitor_pe_library;

typedef struct {
    monitor_platform_clock_result timing;
    unsigned char soc[0x40], clock[0xc8], names[48], cursor[8];
    uint64_t tree_size, stop, missing, width, name_events;
    unsigned stage, written;
    int status;
    vm_monitor_chosen chosen;
    vm_monitor_pe_config config;
    vm_monitor_pe_library library;
} vm_monitor_identity_result;

/* The clock result is preserved before the two root searches move the
 * shared cursor. A missing property leaves the name buffers untouched. */
int vm_monitor_cpu_identity(const vm_monitor_pe_result *,const vm_monitor_boot_recipient_result *,
                            const vm_monitor_pe_seed *,
                            const vm_monitor_identity_seed *,const unsigned char *,size_t,
                            vm_monitor_pe_observer,void *,vm_monitor_identity_result *);
#endif
