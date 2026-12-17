#include "monitor_caller.h"
#include "monitor_preamble.h"
#include <string.h>

typedef mapper_word U;
static int forward_read(void *context, uint64_t pc, uint64_t address, unsigned width, uint64_t *value)
{
    const mapper_bus *bus = context;
    return bus && bus->read && bus->read(bus->opaque, pc, address, width, value);
}
static int forward_write(void *context, uint64_t pc, uint64_t address, unsigned width, uint64_t value)
{
    const mapper_bus *bus = context;
    return bus && bus->write && bus->write(bus->opaque, pc, address, width, value);
}
int vm_monitor_caller(const mapper_bus *bus, U base, const sptm_boot_allocate_state *input,
                      monitor_image_args_result *r, sptm_boot_allocate_state *output)
{
    U value, address, prefix_reads, prefix_writes;
    struct monitor_preamble_state previous, after;
    struct monitor_preamble_result preamble;
    struct monitor_preamble_bus forwarded = {(void *)bus, forward_read, forward_write};
    monitor_image_args_result continuation;
    if (!input || !r || !output) return 4;
    memset(r, 0, sizeof(*r)); *output = *input;
#define AT(off) (base + UINT64_C(0x##off))
#define SET(reg, val) do { output->x[reg] = (val); output->known_mask |= UINT64_C(1) << reg; } while (0)
#define RD(off, reg, addr) do { \
    address = (addr); r->stop = AT(off); \
    if (!bus || !bus->read || !bus->read(bus->opaque, r->stop, address, 8, &value)) { \
        r->status = 1; r->missing = address; r->width = 8; return 1; \
    } \
    ++r->reads; SET(reg, value); \
} while (0)
#define WR(off, addr, val) do { \
    address = (addr); r->stop = AT(off); \
    if (!bus || !bus->write || !bus->write(bus->opaque, r->stop, address, 8, val)) { \
        r->status = 2; r->missing = address; r->width = 8; return 2; \
    } \
    ++r->writes; \
} while (0)
    if (!(output->known_mask & (UINT64_C(1) << 8))) {
        r->status = 5; r->stop = AT(75e3c); r->missing = 8; return 5;
    }
    RD(75e3c, 8, output->x[8] + 0xe38);
    SET(9, AT(a5018));
    SET(19, AT(59000)); /* Actual ADRP75E48, not a supplied output register. */
    RD(75e4c, 10, output->x[19] + 0x228);
    WR(75e50, output->x[9], output->x[8]);
    WR(75e50, output->x[9] + 8, output->x[10]);
    RD(75e58, 8, AT(a5408));
    SET(8, output->x[8] + UINT64_C(0x960000));
    RD(75e64, 10, AT(a51a8));
    WR(75e68, output->x[9] + 16, output->x[8]);
    WR(75e68, output->x[9] + 24, output->x[10]);
    SET(8, AT(65000));
    WR(75e74, output->x[9] + 0x60, output->x[8]);
    _Static_assert(sizeof(previous) == sizeof(*output), "preamble state layout");
    memcpy(&previous, output, sizeof(previous));
    vm_monitor_preamble(&forwarded, base, &previous, &preamble, &after);
    memcpy(output, &after, sizeof(*output));
    r->reads += preamble.reads; r->writes += preamble.writes;
    if (preamble.status || preamble.stop != AT(75efc)) {
        r->status = preamble.status ? preamble.status : 4;
        r->stop = preamble.stop; r->missing = preamble.missing; r->width = preamble.width;
        return r->status;
    }
    prefix_reads = r->reads; prefix_writes = r->writes;
    sptm_boot_allocate_state before_queries = *output;
    vm_monitor_image_args(bus, base, &before_queries, &continuation, output);
    *r = continuation;
    r->reads += prefix_reads; r->writes += prefix_writes;
    return r->status;
#undef WR
#undef RD
#undef SET
#undef AT
}
