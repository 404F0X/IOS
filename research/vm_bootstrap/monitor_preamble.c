#include "monitor_preamble.h"
#include <string.h>

static void set(struct monitor_preamble_state *s, unsigned reg, uint64_t value)
{
    s->x[reg] = value;
    s->known_mask |= UINT64_C(1) << reg;
}
static uint64_t subtract(struct monitor_preamble_state *s, uint64_t a, uint64_t b)
{
    uint64_t value = a - b, sign = UINT64_C(1) << 63;
    s->nzcv = ((value & sign) ? 8 : 0) | (!value ? 4 : 0) |
              (a >= b ? 2 : 0) | (((a ^ b) & (a ^ value) & sign) ? 1 : 0);
    s->nzcv_known = 1;
    return value;
}

int vm_monitor_preamble(const struct monitor_preamble_bus *bus, uint64_t base,
                        const struct monitor_preamble_state *input,
                        struct monitor_preamble_result *r, struct monitor_preamble_state *s)
{
    uint64_t value;
    if (!input || !r || !s) return 4;
    memset(r, 0, sizeof(*r));
    *s = *input;
#define AT(off) (base + UINT64_C(0x##off))
#define RD(off, reg, addr, n) do { \
    uint64_t address = (addr); r->stop = AT(off); \
    if (!bus || !bus->read || !bus->read(bus->opaque, r->stop, address, n, &value)) { \
        r->status = 1; r->missing = address; r->width = n; return 1; \
    } \
    ++r->reads; set(s, reg, n == 4 ? (uint32_t)value : value); \
} while (0)
    set(s, 23, AT(58000));
    RD(75e7c, 0, s->x[23] + 0x268, 8);
    set(s, 22, AT(a53f8));
    RD(75e88, 8, s->x[22], 8);
    set(s, 21, AT(a5000));
    set(s, 20, AT(5b000));
    if (!(s->x[8] & 0x100)) {
        r->stop = AT(76114); r->status = 4; return 4;
    }
    RD(75e98, 8, s->x[21] + 0xa58, 4);
    if (s->x[8]) {
        set(s, 9, AT(a5a68));
        for (;;) {
            RD(75eb8, 11, s->x[9] - 8, 8);
            set(s, 10, subtract(s, s->x[0], s->x[11]));
            if (s->x[0] >= s->x[11]) {
                RD(75ec4, 12, s->x[9] + 8, 4);
                set(s, 11, s->x[11] + (s->x[12] << 14));
                subtract(s, s->x[11], s->x[0]);
                if (s->x[11] > s->x[0]) {
                    RD(75ed4, 8, s->x[9], 8);
                    set(s, 0, s->x[10] + s->x[8]);
                    goto translated;
                }
            }
            set(s, 9, s->x[9] + 24);
            set(s, 8, subtract(s, s->x[8], 1));
            if (!s->x[8]) break;
        }
    }
    r->stop = AT(75ee0); r->pending_target = AT(8d558);
    r->return_pc = AT(75ee4); r->arguments[0] = s->x[0];
    r->status = 4;
    return 4;
translated:
    set(s, 24, AT(a5038));
    r->stop = AT(75eec);
    if (!bus || !bus->write || !bus->write(bus->opaque, r->stop, s->x[24], 8, s->x[0])) {
        r->status = 2; r->missing = s->x[24]; r->width = 8; return 2;
    }
    ++r->writes;
    set(s, 0, AT(66fe));
    set(s, 1, 1);
    r->stop = AT(75efc); r->pending_target = AT(72858); r->return_pc = AT(75f00);
    r->arguments[0] = s->x[0]; r->arguments[1] = s->x[1];
    return 0;
#undef RD
#undef AT
}
