/* Ordinary boot CPU topology loading; exact instruction-PC Bus operations. */
#include "sptm_entry_slot_cpu.h"
#include "sptm_io_ranges.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *up;
    mapper_bus bus;
    U base, last_lr;
    unsigned lr_known;
    sptm_boot_allocate_state *s;
    sptm_entry_slot_cpu_result *r;
    jmp_buf fault;
} H;
static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->r->status = status;
    h->r->stop = pc;
    h->r->missing = missing;
    h->r->width = width;
    longjmp(h->fault, 1);
}
static void need(H *h, U pc, unsigned n) {
    if ((n < 31 && (h->s->known_mask & (UINT64_C(1) << n))) || (n == 31 && h->s->sp_known))
        return;
    halt(h, 5, pc, n, 0);
}
static void set(H *h, unsigned n, U v) {
    h->s->x[n] = v;
    h->s->known_mask |= UINT64_C(1) << n;
}
static U x(H *h, U pc, unsigned n) {
    need(h, pc, n);
    return h->s->x[n];
}
static int proxy_read(void *opaque, U pc, U a, unsigned n, U *v) {
    H *h = opaque;
    int ok = h->up && h->up->read && h->up->read(h->up->opaque, pc, a, n, v);
    if (ok)
        h->r->reads++;
    return ok;
}
static int proxy_physical(void *opaque, U pc, U a, unsigned n, U *v) {
    H *h = opaque;
    int ok = h->up && h->up->physical && h->up->physical(h->up->opaque, pc, a, n, v);
    if (ok)
        h->r->reads++;
    return ok;
}
static int proxy_write(void *opaque, U pc, U a, unsigned n, U v) {
    H *h = opaque;
    int ok = h->up && h->up->write && h->up->write(h->up->opaque, pc, a, n, v);
    if (ok)
        h->r->writes++;
    return ok;
}
static int proxy_action(void *opaque, unsigned kind, U pc, U operand, U *v) {
    H *h = opaque;
    h->r->actions++;
    int ok = h->up && h->up->action && h->up->action(h->up->opaque, kind, pc, operand, v);
    if (ok && kind == 18) {
        h->last_lr = operand;
        h->lr_known = 1;
    }
    return ok;
}
static U rd(H *h, U pc, U a, unsigned n) {
    U v = 0;
    if (!proxy_read(h, pc, a, n, &v))
        halt(h, 1, pc, a, n);
    return n < 8 ? v & ((UINT64_C(1) << (8 * n)) - 1) : v;
}
static void wr(H *h, U pc, U a, unsigned n, U v) {
    if (n < 8)
        v &= (UINT64_C(1) << (8 * n)) - 1;
    if (!proxy_write(h, pc, a, n, v))
        halt(h, 2, pc, a, n);
}
static U sp(H *h, U pc) {
    need(h, pc, 31);
    return h->s->sp;
}
static void ld(H *h, U pc, unsigned d, unsigned a, U off, unsigned n) {
    U addr = x(h, pc, a) + off;
    set(h, d, rd(h, pc, addr, n));
}
static void lds(H *h, U pc, unsigned d, U off, unsigned n) {
    set(h, d, rd(h, pc, sp(h, pc) + off, n));
}
static void lp(H *h, U pc, U a, unsigned d, unsigned e) {
    U first = rd(h, pc, a, 8), second = rd(h, pc, a + 8, 8);
    set(h, d, first);
    set(h, e, second);
}
static void pair(H *h, U pc, U a, unsigned d, unsigned e) {
    U first = x(h, pc, d), second = x(h, pc, e);
    wr(h, pc, a, 8, first);
    wr(h, pc, a + 8, 8, second);
}
static U cmp(H *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX, sign = UINT64_C(1) << (bits - 1);
    a &= mask;
    b &= mask;
    U v = (a - b) & mask;
    h->s->nzcv = ((v & sign) ? 8 : 0) | (!v ? 4 : 0) | (a >= b ? 2 : 0) |
                 (((a ^ b) & (a ^ v) & sign) ? 1 : 0);
    h->s->nzcv_known = 1;
    return v;
}
static U act(H *h, unsigned kind, U pc, U word, U operand, U modifier) {
    U v = modifier;
    if (!proxy_action(h, kind, pc, operand, &v))
        halt(h, 3, pc, word, 0);
    return v;
}
static void boundary(H *h, U pc, U target) { halt(h, 4, pc, target, 0); }
static void helper(H *h, U call, U entry, int debug) {
    need(h, call, 31);
    for (unsigned i = 19; i < 30; i++)
        need(h, call, i);
    set(h, 30, call + 4);
    h->lr_known = 0;
    U stop = 0, missing = 0, width = 0, value = 0;
    unsigned status = 0, returned = 0;
    service_table_call pending = {0};
    if (debug) {
        sptm_debug_header_result r;
        vm_sptm_debug_header_at_reference(&h->bus, h->base, entry, h->s->x, h->s->sp, call + 4, 8,
                                          0, 0, &r);
        stop = r.stop;
        missing = r.missing;
        width = r.width;
        value = r.value;
        status = r.status;
        returned = r.returned;
        pending = r.pending;
    } else {
        sptm_io_ranges_result r;
        vm_sptm_io_ranges_at_reference(&h->bus, h->base, entry, h->s->x, h->s->sp, call + 4, 8, 0,
                                       0, &r);
        stop = r.stop;
        missing = r.missing;
        width = r.width;
        value = r.value;
        status = r.status;
        returned = r.returned;
        pending = r.pending;
    }
    if (status || !returned || stop != call + 4) {
        /* Existing helpers do not export their in-flight architectural frame. */
        h->s->known_mask &= UINT64_C(1) << 18;
        h->s->sp_known = 0;
        h->s->nzcv_known = 0;
        if (pending.target)
            boundary(h, pending.pc, pending.target);
        halt(h, status ? status : 4, stop, missing, width);
    }
    h->s->known_mask &= UINT64_C(0x3ffc0000);
    h->s->nzcv_known = 0;
    set(h, 0, value);
    if (h->lr_known)
        set(h, 30, h->last_lr);
}
static void diagnostic(H *h, unsigned kind) {
    U local = sp(h, S(73100));
    if (kind == 0) {
        set(h, 8, S(6789));
        wr(h, S(73168), local, 8, h->s->x[8]);
        set(h, 0, S(67c8));
        boundary(h, S(73174), S(94a84));
    }
    if (kind == 1) {
        set(h, 8, S(6789));
        pair(h, S(73180), local, 8, 19);
        set(h, 0, S(6823));
        boundary(h, S(7318c), S(94a84));
    }
    if (kind == 2) {
        set(h, 8, S(6789));
        wr(h, S(73104), local, 8, h->s->x[8]);
        set(h, 0, S(6806));
        boundary(h, S(73110), S(94a84));
    }
    if (kind == 3) {
        set(h, 8, S(6789));
        wr(h, S(7311c), local, 8, h->s->x[8]);
        set(h, 0, S(6858));
        boundary(h, S(73128), S(94a44));
    }
    if (kind == 4) {
        set(h, 9, S(6789));
        pair(h, S(73134), local, 9, 8);
        set(h, 0, S(687a));
        boundary(h, S(73140), S(94a84));
    }
    if (kind == 5) {
        set(h, 8, S(cc20));
        set(h, 9, 0x20000);
        pair(h, S(73150), local, 8, 9);
        set(h, 0, S(cbf5));
        boundary(h, S(7315c), S(94a44));
    }
    if (kind == 6) {
        set(h, 8, S(6789));
        wr(h, S(731f0), local, 8, h->s->x[8]);
        set(h, 0, S(67e3));
        boundary(h, S(731fc), S(94a84));
    }
}
static void capacity_error(H *h) {
    U local = sp(h, S(73194));
    set(h, 11, 10);
    set(h, 9, S(67bf));
    set(h, 10, S(67b3));
    pair(h, S(731a8), local + 0x38, 9, 11);
    pair(h, S(731ac), local + 0x28, 10, 8);
    set(h, 8, S(67a7));
    set(h, 9, 0x471);
    set(h, 10, S(679b));
    pair(h, S(731c4), local + 0x18, 8, 19);
    pair(h, S(731c8), local + 8, 10, 9);
    set(h, 8, S(6789));
    set(h, 1, S(ed5c));
    wr(h, S(731dc), local, 8, h->s->x[8]);
    set(h, 0, 0x11);
    boundary(h, S(731e4), S(94a64));
}
static void check_child(H *h, U pc, unsigned wrapper) {
    lp(h, pc, x(h, pc, wrapper), 8, 9);
    set(h, 9, h->s->x[9] + h->s->x[8]);
    cmp(h, h->s->x[8], x(h, pc + 8, 0), 64);
    if (!(h->s->nzcv & 2) || (h->s->nzcv & 4))
        cmp(h, h->s->x[9], h->s->x[0], 64);
    else {
        h->s->nzcv = 0;
        h->s->nzcv_known = 1;
    }
    if (!(h->s->nzcv & 2))
        boundary(h, S(73190), S(79418));
    set(h, 20, h->s->x[0]);
    h->r->node = h->s->x[20];
}
static void property_args(H *h, U load, U pairpc, U name, U addpc, U movpc) {
    ld(h, load, 8, 24, 0x9a0, 8);
    lp(h, pairpc, h->s->x[8], 4, 5);
    set(h, 1, name);
    /* ADR/NOP have no memory effect; subsequent ADDs use the current SP. */
    set(h, 2, sp(h, addpc) + 0x50);
    set(h, 3, sp(h, addpc + 4) + 0x4c);
    if (movpc)
        set(h, 0, x(h, movpc, 20));
}
static void property_result(H *h, U pc) {
    cmp(h, x(h, pc, 0), 1, 32);
    if (!(h->s->nzcv & 4))
        diagnostic(h, 3);
    lds(h, pc + 8, 8, 0x4c, 4);
    cmp(h, h->s->x[8], 16, 32);
    if (!(h->s->nzcv & 4))
        diagnostic(h, 4);
}
static void existing_return(H *h) {
    U local = sp(h, S(730dc));
    lp(h, S(730dc), local + 0xb0, 29, 30);
    lp(h, S(730e0), local + 0xa0, 20, 19);
    lp(h, S(730e4), local + 0x90, 22, 21);
    lp(h, S(730e8), local + 0x80, 24, 23);
    lp(h, S(730ec), local + 0x70, 26, 25);
    lp(h, S(730f0), local + 0x60, 28, 27);
    h->s->sp = local + 0xc0;
    U ret = act(h, 18, S(730f8), UINT64_C(0xd65f0fff), h->s->x[30], h->s->sp);
    if (ret != S(896b8))
        halt(h, 4, ret, ret, 0);
    set(h, 0, 0);
    boundary(h, S(896bc), S(89d5c));
}
static void run(H *h) {
    set(h, 8, act(h, 12, S(896ac), UINT64_C(0xd53800a8), 0, 0));
    set(h, 0, h->s->x[8] & 0xffff);
    h->r->cpu_id = h->s->x[0];
    set(h, 30, S(896b8));
    set(h, 30, act(h, 17, S(72dfc), UINT64_C(0xd503237f), h->s->x[30], sp(h, S(72dfc))));
    h->s->sp -= 0xc0;
    U local = h->s->sp;
    pair(h, S(72e04), local + 0x60, 28, 27);
    pair(h, S(72e08), local + 0x70, 26, 25);
    pair(h, S(72e0c), local + 0x80, 24, 23);
    pair(h, S(72e10), local + 0x90, 22, 21);
    pair(h, S(72e14), local + 0xa0, 20, 19);
    pair(h, S(72e18), local + 0xb0, 29, 30);
    set(h, 29, local + 0xb0);
    set(h, 8, S(a53f8));
    ld(h, S(72e28), 8, 8, 0, 8);
    if (h->s->x[8] & 0x20000)
        diagnostic(h, 5);
    set(h, 19, x(h, S(72e30), 0));
    set(h, 25, S(a5000));
    ld(h, S(72e38), 8, 25, 0x1a0, 2);
    cmp(h, h->s->x[8], 9, 32);
    if ((h->s->nzcv & 2) && !(h->s->nzcv & 4))
        capacity_error(h);
    if (h->s->x[8]) {
        set(h, 9, S(9cdf0));
        for (;;) {
            ld(h, S(72e50), 10, 9, 0, 8);
            cmp(h, h->s->x[10], h->s->x[19], 64);
            if (h->s->nzcv & 4)
                existing_return(h);
            set(h, 9, h->s->x[9] + 0xe40);
            U old = h->s->x[8];
            set(h, 8, cmp(h, old, 1, 64));
            if (h->s->nzcv & 4)
                break;
        }
    }
    wr(h, S(72e68), local + 0x58, 8, 0);
    set(h, 24, S(58000));
    ld(h, S(72e70), 0, 24, 0x9a0, 8);
    set(h, 2, S(67c2));
    set(h, 3, local + 0x58);
    set(h, 1, 0);
    helper(h, S(72e84), S(72440), 0);
    cmp(h, x(h, S(72e88), 0), 1, 32);
    if (!(h->s->nzcv & 4))
        diagnostic(h, 0);
    ld(h, S(72e90), 8, 24, 0x9a0, 8);
    if (!h->s->x[8])
        diagnostic(h, 6);
    lds(h, S(72e98), 21, 0x58, 8);
    if (!h->s->x[21])
        ld(h, S(72ea0), 21, 8, 0, 8);
    h->r->cpus = h->s->x[21];
    ld(h, S(72ea4), 8, 21, 4, 4);
    if (!h->s->x[8])
        diagnostic(h, 1);
    ld(h, S(72eac), 22, 24, 0x9a0, 8);
    set(h, 0, h->s->x[22]);
    set(h, 1, h->s->x[21]);
    helper(h, S(72eb8), S(72610), 0);
    check_child(h, S(72ebc), 22);
    wr(h, S(72ed4), local + 0x50, 8, 0);
    property_args(h, S(72ed8), S(72edc), S(a192), S(72ee8), 0);
    helper(h, S(72ef0), S(726a0), 1);
    cmp(h, x(h, S(72ef4), 0), 1, 32);
    if (!(h->s->nzcv & 4))
        diagnostic(h, 2);
    lds(h, S(72efc), 8, 0x50, 8);
    ld(h, S(72f00), 8, 8, 0, 4);
    cmp(h, h->s->x[8], h->s->x[19], 64);
    if (!(h->s->nzcv & 4)) {
        set(h, 26, 0);
        set(h, 22, S(a192));
        do {
            ld(h, S(72f18), 8, 21, 4, 4);
            set(h, 26, h->s->x[26] + 1);
            cmp(h, h->s->x[26], h->s->x[8], 64);
            if (h->s->nzcv & 2)
                diagnostic(h, 1);
            ld(h, S(72f28), 23, 24, 0x9a0, 8);
            set(h, 0, h->s->x[23]);
            set(h, 1, x(h, S(72f30), 20));
            helper(h, S(72f34), S(727c4), 0);
            check_child(h, S(72f38), 23);
            wr(h, S(72f50), local + 0x50, 8, 0);
            ld(h, S(72f54), 8, 24, 0x9a0, 8);
            lp(h, S(72f58), h->s->x[8], 4, 5);
            set(h, 2, local + 0x50);
            set(h, 3, local + 0x4c);
            set(h, 1, h->s->x[22]);
            helper(h, S(72f68), S(726a0), 1);
            cmp(h, x(h, S(72f6c), 0), 1, 32);
            if (!(h->s->nzcv & 4))
                diagnostic(h, 2);
            lds(h, S(72f74), 8, 0x50, 8);
            ld(h, S(72f78), 8, 8, 0, 4);
            cmp(h, h->s->x[8], h->s->x[19], 64);
        } while (!(h->s->nzcv & 4));
    }
    ld(h, S(72f84), 23, 25, 0x1a0, 2);
    set(h, 8, 0xe40);
    set(h, 27, S(9c030));
    set(h, 26, (U)((int64_t)(int32_t)h->s->x[23] * (int64_t)(int32_t)h->s->x[8]) + h->s->x[27]);
    h->r->record = h->s->x[26];
    set(h, 8, (h->s->x[23] + 1) & UINT64_C(0xffffffff));
    wr(h, S(72f9c), h->s->x[25] + 0x1a0, 2, h->s->x[8]);
    wr(h, S(72fa0), h->s->x[26] + 0xdc8, 2, h->s->x[23]);
    wr(h, S(72fa4), h->s->x[26] + 0xdc0, 8, h->s->x[19]);
    wr(h, S(72fa8), local + 0x50, 8, 0);
    wr(h, S(72fac), local + 0x4c, 4, 0);
    property_args(h, S(72fb0), S(72fb4), S(684b), S(72fc0), S(72fc8));
    helper(h, S(72fcc), S(726a0), 1);
    property_result(h, S(72fd0));
    lds(h, S(72fe4), 8, 0x50, 8);
    lp(h, S(72fe8), h->s->x[8], 19, 22);
    property_args(h, S(72fec), S(72ff0), S(689f), S(72ffc), S(73004));
    helper(h, S(73008), S(726a0), 1);
    property_result(h, S(7300c));
    lds(h, S(73020), 8, 0x50, 8);
    lp(h, S(73024), h->s->x[8], 21, 25);
    property_args(h, S(73028), S(7302c), S(68ac), S(73038), S(73040));
    helper(h, S(73044), S(726a0), 1);
    property_result(h, S(73048));
    set(h, 8, 0x3fff);
    set(h, 8, x(h, S(73060), 22) + h->s->x[8]);
    set(h, 1, h->s->x[8] >> 14);
    set(h, 8, 0x3fff);
    set(h, 8, x(h, S(7306c), 25) + h->s->x[8]);
    set(h, 20, h->s->x[8] >> 14);
    lds(h, S(73074), 8, 0x50, 8);
    lp(h, S(73078), h->s->x[8], 22, 8);
    set(h, 9, 0xe40);
    set(h, 24,
        (U)((int64_t)(int32_t)x(h, S(73080), 23) * (int64_t)(int32_t)h->s->x[9]) +
            x(h, S(73080), 27));
    set(h, 9, 0x3fff);
    wr(h, S(73088), h->s->x[24] + 0xdd0, 8, x(h, S(73088), 19));
    set(h, 8, h->s->x[8] + h->s->x[9]);
    set(h, 23, h->s->x[8] >> 14);
    wr(h, S(73094), h->s->x[24] + 0xdd8, 8, x(h, S(73094), 21));
    wr(h, S(73098), h->s->x[24] + 0xde0, 8, h->s->x[22]);
    set(h, 0, h->s->x[19]);
    set(h, 2, 0);
    h->r->stop = S(730a4);
}
int vm_sptm_entry_slot_cpu_reference(const mapper_bus *b, U base, U entry,
                                     const sptm_boot_allocate_state *input,
                                     sptm_entry_slot_cpu_result *r, sptm_boot_allocate_state *out) {
    if (!r || !out)
        return 4;
    memset(r, 0, sizeof(*r));
    if (!input) {
        memset(out, 0, sizeof(*out));
        r->status = 4;
        r->stop = entry;
        r->missing = entry;
        return 4;
    }
    *out = *input;
    H h = {.up = b, .base = base, .s = out, .r = r};
    h.bus = (mapper_bus){&h, proxy_read, proxy_physical, proxy_write, proxy_action};
    if (!setjmp(h.fault)) {
        if (entry != base + 0x896ac)
            halt(&h, 4, entry, entry, 0);
        run(&h);
    }
    return (int)r->status;
}

/* The CPU arena is a per-index physical page in the boot allocation.
 * After region publication, resolve it using the same 24-byte table as
 * the caller. Earlier phases use the linear physical and virtual bases. */
static void resolve_arena(H *h, sptm_entry_slot_cpu_init_result *out) {
    U *regs = h->s->x;
    set(h, 8, rd(h, S(89da8), S(59268), 8));
    set(h, 0, regs[8] + (regs[20] << 14));
    set(h, 8, rd(h, S(89db8), S(a53f8), 8));
    if (!(regs[8] & 0x100)) {
        set(h, 8, rd(h, S(89ec0), S(5bb40), 8));
        set(h, 9, rd(h, S(89ec8), S(59220), 8));
        set(h, 8, regs[0] - regs[8]);
        set(h, 0, regs[8] + regs[9]);
        return;
    }
    set(h, 8, rd(h, S(89dc4), S(a5a58), 4));
    if (regs[8])
        set(h, 9, S(a5a68));
    while (regs[8]) {
        out->rows++;
        ld(h, S(89de4), 11, 9, -UINT64_C(8), 8);
        set(h, 10, cmp(h, regs[0], regs[11], 64));
        if (regs[0] >= regs[11]) {
            ld(h, S(89df0), 12, 9, 8, 4);
            set(h, 11, regs[11] + (regs[12] << 14));
            cmp(h, regs[11], regs[0], 64);
            if (regs[0] < regs[11]) {
                ld(h, S(89e00), 8, 9, 0, 8);
                set(h, 0, regs[10] + regs[8]);
                return;
            }
        }
        set(h, 9, regs[9] + 24);
        set(h, 8, cmp(h, regs[8], 1, 64));
    }
    boundary(h, S(89e0c), S(8d558));
}

static void initialize_record(H *h, sptm_entry_slot_cpu_init_result *out) {
    set(h, 0, 0);
    set(h, 30, S(896c0));
    set(h, 30, act(h, 17, S(89d5c), UINT64_C(0xd503237f),
                   h->s->x[30], sp(h, S(89d5c))));
    h->s->sp -= 0x50;
    U local = h->s->sp;
    pair(h, S(89d64), local + 0x30, 20, 19);
    pair(h, S(89d68), local + 0x40, 29, 30);
    set(h, 29, local + 0x40);
    uint32_t index = (uint32_t)h->s->x[0];
    out->cpu.cpu_id = index;
    cmp(h, index, 10, 32);
    if (index >= 10)
        boundary(h, S(89e84), S(89e84));
    set(h, 19, S(9c030));
    U record = h->s->x[19] + (U)index * 0xe40;
    out->cpu.record = record;
    set(h, 8, record);
    ld(h, S(89d88), 8, 8, 1, 1);
    if (h->s->x[8])
        boundary(h, S(89ea4), S(89ea4));
    set(h, 20, index);
    set(h, 8, record);
    wr(h, S(89d9c), record + 0x410, 1, 0);
    wr(h, S(89da0), record + 0x438, 1, 0);
    resolve_arena(h, out);
    set(h, 8, record);
    wr(h, S(89e18), record + 0xe38, 8, h->s->x[0]);
    set(h, 9, 0xff);
    wr(h, S(89e20), record + 0xe02, 1, h->s->x[9]);
    out->q0[0] = rd(h, S(89e28), S(fb50), 8);
    out->q0[1] = rd(h, S(89e28), S(fb58), 8);
    out->q0_valid = 1;
    wr(h, S(89e2c), local + 0x20, 8, out->q0[0]);
    wr(h, S(89e2c), local + 0x28, 8, out->q0[1]);
    lds(h, S(89e30), 9, 0x28, 8);
    wr(h, S(89e34), record + 0xe30, 8, h->s->x[9]);
    lds(h, S(89e38), 9, 0x20, 8);
    wr(h, S(89e3c), record + 0xe28, 8, h->s->x[9]);
    set(h, 9, 14);
    wr(h, S(89e44), record + 0xe20, 8, h->s->x[9]);
    wr(h, S(89e48), record + 0xe00, 2, 0);
    set(h, 9, act(h, 12, S(89e4c), UINT64_C(0xd53800a9), 0, 0));
    uint32_t bit = UINT32_C(1) << ((h->s->x[9] >> 8) & 31);
    set(h, 9, bit);
    set(h, 10, S(a53f2));
    /* LDSETH executes as one RMW in the existing serial Normal RAM domain. */
    U old = rd(h, S(89e64), S(a53f2), 2);
    wr(h, S(89e64), S(a53f2), 2, old | bit);
    set(h, 10, old);
    h->s->nzcv = old & bit ? 0 : 4;
    h->s->nzcv_known = 1;
    set(h, 9, !(old & bit));
    wr(h, S(89e70), record + 2, 1, h->s->x[9]);
    lp(h, S(89e74), local + 0x40, 29, 30);
    lp(h, S(89e78), local + 0x30, 20, 19);
    h->s->sp = local + 0x50;
    U next = act(h, 18, S(89e80), UINT64_C(0xd65f0fff), h->s->x[30], h->s->sp);
    if (next != S(896c0))
        boundary(h, next, next);
    h->r->stop = next;
}

static void execute_init(H *h, U entry, sptm_entry_slot_cpu_init_result *out) {
    if (setjmp(h->fault))
        return;
    if (entry != S(896b8))
        boundary(h, entry, entry);
    initialize_record(h, out);
}

int vm_sptm_entry_slot_cpu_init_reference(
    const mapper_bus *bus, U base, U entry, const sptm_boot_allocate_state *input,
    sptm_entry_slot_cpu_init_result *result, sptm_boot_allocate_state *out) {
    if (!bus || !input || !result || !out)
        return 4;
    memset(result, 0, sizeof(*result));
    *out = *input;
    H h = {.up = bus, .base = base, .s = out, .r = &result->cpu};
    execute_init(&h, entry, result);
    return (int)result->cpu.status;
}
