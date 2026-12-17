#ifndef VM_MONITOR_PREAMBLE_H
#define VM_MONITOR_PREAMBLE_H
#include <stdint.h>

typedef int (*monitor_preamble_read)(void *, uint64_t, uint64_t, unsigned, uint64_t *);
typedef int (*monitor_preamble_write)(void *, uint64_t, uint64_t, unsigned, uint64_t);
struct monitor_preamble_bus {
    void *opaque;
    monitor_preamble_read read;
    monitor_preamble_write write;
};
struct monitor_preamble_state {
    uint64_t x[31], known_mask, sp, nzcv;
    unsigned sp_known, nzcv_known;
};
struct monitor_preamble_result {
    uint64_t stop, missing, width, reads, writes, pending_target, return_pc, arguments[2];
    unsigned status;
};
/* Continue ordinary metadata instructions from saved debug-publish+75E78.
 * Status 0 stops BEFORE BL75EFC -> required-property helper72858.
 * Other statuses: 1 missing read, 2 missing write, 4 earlier external branch.
 * No helper call, privileged instruction or return-signing operation executes.
 * Input X19 is preserved: its earlier75E48 producer is outside this fragment.
 */
int vm_monitor_preamble(const struct monitor_preamble_bus *, uint64_t base,
                        const struct monitor_preamble_state *,
                        struct monitor_preamble_result *, struct monitor_preamble_state *);
#endif
