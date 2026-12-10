#ifndef SPTM_LOADER_REGIONS_H
#define SPTM_LOADER_REGIONS_H
#include <stdint.h>

/* Result of the actual726a0 query ABI: W0 status, property byte length and
 * payload address. Query status1 means found; it is separate from callback
 * completion status. No physical address or region value is manufactured. */
struct loader_property {int32_t status;uint32_t size;uint64_t address;};
struct loader_region_services {
    void *context;
    int (*read)(void *,uint64_t,void *,uint64_t);
    int (*write)(void *,uint64_t,const void *,uint64_t);
    int (*query)(void *,uint64_t call_pc,uint64_t node,uint64_t name,
                 uint64_t dt_base,uint64_t dt_length,struct loader_property *);
    int (*physical_fallback)(void *,uint64_t call_pc,uint64_t physical,uint64_t *);
};
struct loader_region_result {
    uint64_t stop_pc;          /* 89384 before barriers, or real dependency */
    uint64_t diagnostic_pc;    /* 94a44/94a84 when stop_pc is947d4 */
    uint64_t diagnostic_origin;/* branch/format site in the target */
    uint64_t format;
    uint64_t property;
    uint64_t detail;           /* actual query status or invalid byte size */
    uint64_t query_caller;
};
/* Complete data semantics890a8..89384, including72858's required-property
 * validation. X0 at890a8 is the actual preceding ADR's SPTM-ro string.
 * The three required payloads and optional SPTMDebug payload must be16B.
 * They supply physical starts, translated through the target region rows.
 * A missing required property reaches72858->94a44->947d4. Callback faults
 * return their exact nonzero status immediately, with stop_pc=0; previously
 * successful writes persist. No TTBR/barrier operation is executed here. */
int sptm_loader_regions(const struct loader_region_services *,uint64_t base,
                        struct loader_region_result *);
#endif
