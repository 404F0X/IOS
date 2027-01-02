#include "monitor_image_args.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base;
    sptm_boot_allocate_state *s;
    monitor_image_args_result *r;
    jmp_buf fault;
} Context;
#define AT(off) (h->base + UINT64_C(0x##off))
static void stop(Context *h, unsigned status, U pc, U missing, U width)
{
    h->r->status = status; h->r->stop = pc;
    h->r->missing = missing; h->r->width = width;
    longjmp(h->fault, 1);
}
static void set(Context *h, unsigned reg, U value)
{
    h->s->x[reg] = value; h->s->known_mask |= UINT64_C(1) << reg;
}
static U read_word(Context *h, U pc, U address, unsigned width)
{
    U value = 0;
    if (!h->bus || !h->bus->read || !h->bus->read(h->bus->opaque, pc, address, width, &value))
        stop(h, 1, pc, address, width);
    ++h->r->reads;
    return width == 4 ? (uint32_t)value : value;
}
static void store(Context *h, U pc, U address, unsigned width, U value)
{
    if (!h->bus || !h->bus->write || !h->bus->write(h->bus->opaque, pc, address, width, value))
        stop(h, 2, pc, address, width);
    ++h->r->writes;
}
static U subtract(Context *h, U a, U b)
{
    U value = a - b, sign = UINT64_C(1) << 63;
    h->s->nzcv = ((value & sign) ? 8 : 0) | (!value ? 4 : 0) |
                  (a >= b ? 2 : 0) | (((a ^ b) & (a ^ value) & sign) ? 1 : 0);
    h->s->nzcv_known = 1;
    return value;
}
static void query(Context *h, unsigned index, U call)
{
    sptm_debug_header_result result;
    set(h, 30, call + 4);
    vm_sptm_debug_header_at_reference(h->bus, h->base, AT(72858), h->s->x,
                                     h->s->sp, call + 4, 8, 0, 0, &result);
    h->r->reads += result.reads;
    h->r->writes += result.writes;
    h->r->actions += result.actions;
    if (result.status || !result.returned || result.stop != call + 4) {
        h->r->pending = result.pending;
        h->s->known_mask = 0; h->s->sp_known = h->s->nzcv_known = 0;
        stop(h, result.status ? result.status : 4, result.stop, result.missing, result.width);
    }
    h->r->properties[index] = result.value;
    ++h->r->query_count;
    h->s->known_mask &= UINT64_C(0x3ffc0000);
    h->s->nzcv_known = 0;
    set(h, 0, result.value);
}
static void translate(Context *h, unsigned index)
{
    static const U flags[] = {0x75f54, 0x75fc4}, count[] = {0x75f5c, 0x75fcc};
    static const U row[] = {0x75f7c, 0x75fec}, pages[] = {0x75f88, 0x75ff8};
    static const U address[] = {0x75f98, 0x76008}, fallback[] = {0x75fa4, 0x76014};
    static const U linear[] = {0x7612c, 0x76144};
    U *x = h->s->x;
    set(h, 8, read_word(h, h->base + flags[index], x[22], 8));
    if (!(x[8] & 0x100)) stop(h, 4, h->base + linear[index], h->base + linear[index], 0);
    set(h, 8, read_word(h, h->base + count[index], x[21] + 0xa58, 4));
    if (x[8]) {
        set(h, 9, AT(a5a68));
        for (;;) {
            set(h, 11, read_word(h, h->base + row[index], x[9] - 8, 8));
            set(h, 10, subtract(h, x[0], x[11]));
            if (x[0] >= x[11]) {
                set(h, 12, read_word(h, h->base + pages[index], x[9] + 8, 4));
                set(h, 11, x[11] + (x[12] << 14));
                subtract(h, x[11], x[0]);
                if (x[11] > x[0]) {
                    set(h, 8, read_word(h, h->base + address[index], x[9], 8));
                    set(h, 0, x[10] + x[8]);
                    return;
                }
            }
            set(h, 9, x[9] + 24);
            set(h, 8, subtract(h, x[8], 1));
            if (!x[8]) break;
        }
    }
    h->r->pending.pc = h->base + fallback[index];
    h->r->pending.target = AT(8d558);
    h->r->pending.return_pc = h->r->pending.pc + 4;
    h->r->pending.arguments[0] = x[0]; h->r->pending.defined_argument_mask = 1;
    stop(h, 4, h->r->pending.pc, AT(8d558), 0);
}
static void execute(Context *h)
{
    U *x = h->s->x;
    query(h, 0, AT(75efc));
    set(h, 8, read_word(h, AT(75f00), x[0], 8));
    set(h, 9, read_word(h, AT(75f04), x[23] + 0x268, 8));
    set(h, 10, 0x3fff);
    set(h, 8, ((x[8] - x[9]) + x[10]) & ~UINT64_C(0x3fff));
    set(h, 9, AT(592d8));
    store(h, AT(75f20), x[24] + 8, 8, x[8]);
    store(h, AT(75f20), x[24] + 16, 8, x[9]);
    set(h, 8, 10);
    store(h, AT(75f28), x[24] + 24, 4, x[8]);
    set(h, 8, read_word(h, AT(75f30), AT(59278), 8));
    set(h, 9, read_word(h, AT(75f38), AT(592d0), 8));
    store(h, AT(75f3c), x[24] + 32, 8, x[8]);
    store(h, AT(75f3c), x[24] + 40, 8, x[9]);
    set(h, 0, AT(66f4)); set(h, 1, 1);
    query(h, 1, AT(75f4c));
    set(h, 0, read_word(h, AT(75f50), x[0], 8));
    translate(h, 0);
    set(h, 8, AT(a5000));
    store(h, AT(75fac), x[8] + 0x68, 8, x[0]);
    set(h, 0, AT(69ab)); set(h, 1, 1);
    query(h, 2, AT(75fbc));
    set(h, 0, read_word(h, AT(75fc0), x[0], 8));
    translate(h, 1);
    set(h, 8, AT(a5070));
    store(h, AT(76020), x[8], 8, x[0]);
    h->r->stop = AT(76024);
}
int vm_monitor_image_args(const mapper_bus *bus, U base, const sptm_boot_allocate_state *input,
                          monitor_image_args_result *r, sptm_boot_allocate_state *output)
{
    if (!input || !r || !output) return 4;
    memset(r, 0, sizeof(*r)); *output = *input;
    Context storage = {.bus = bus, .base = base, .s = output, .r = r};
    if (!setjmp(storage.fault)) execute(&storage);
    return r->status;
}
