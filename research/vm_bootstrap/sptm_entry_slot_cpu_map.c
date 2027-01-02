/* Ordinary boot CPU I/O resources: actual8829C caller and three map calls. */
#include "sptm_entry_slot_cpu_map.h"
#include "sptm_boot_tables.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *up;
    mapper_bus bus;
    U base;
    sptm_boot_allocate_state *s;
    sptm_entry_slot_cpu_map_result *r;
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
static U x(H *h, U pc, unsigned n) {
    need(h, pc, n);
    return h->s->x[n];
}
static void set(H *h, unsigned n, U v) {
    h->s->x[n] = v;
    h->s->known_mask |= UINT64_C(1) << n;
}
static U sp(H *h, U pc) {
    need(h, pc, 31);
    return h->s->sp;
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
    return h->up && h->up->action && h->up->action(h->up->opaque, kind, pc, operand, v);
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
static void ld(H *h, U pc, unsigned d, unsigned a, U off, unsigned n) {
    U address = x(h, pc, a) + off;
    set(h, d, rd(h, pc, address, n));
}
static void pair(H *h, U pc, U a, unsigned first, unsigned second) {
    U v = x(h, pc, first), w = x(h, pc, second);
    wr(h, pc, a, 8, v);
    wr(h, pc, a + 8, 8, w);
}
static void lp(H *h, U pc, U a, unsigned first, unsigned second) {
    U v = rd(h, pc, a, 8), w = rd(h, pc, a + 8, 8);
    set(h, first, v);
    set(h, second, w);
}
static void cmp(H *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX, sign = UINT64_C(1) << (bits - 1);
    a &= mask;
    b &= mask;
    U v = (a - b) & mask;
    h->s->nzcv = ((v & sign) ? 8 : 0) | (!v ? 4 : 0) | (a >= b ? 2 : 0) |
                 (((a ^ b) & (a ^ v) & sign) ? 1 : 0);
    h->s->nzcv_known = 1;
}
static U auth(H *h, unsigned kind, U pc, U word, U operand, U modifier) {
    U v = modifier;
    if (!proxy_action(h, kind, pc, operand, &v))
        halt(h, 3, pc, word, 0);
    return v;
}
static void boundary(H *h, U pc, U target) { halt(h, 4, pc, target, 0); }
/* The existing state API owns every allocator/table instruction and strict
 * inner stop. Its state is copied before examining success, including when
 * allocation first stops at its real permissions dependency. */
static void tables(H *h, U call, U entry) {
    need(h, call, 31);
    for (unsigned i = 0; i < (entry == S(87de4) ? 6 : 5); i++)
        need(h, call, i);
    for (unsigned i = 19; i < 30; i++)
        need(h, call, i);
    set(h, 30, call + 4);
    if (entry == S(87de4))
        h->r->reservations++;
    else
        h->r->commits++;
    sptm_boot_tables_result r;
    sptm_boot_tables_state s;
    vm_sptm_boot_tables_state_at_reference(&h->bus, h->base, entry, h->s->x, h->s->sp, call + 4, 8,
                                           0, 0, &r, &s);
    memcpy(h->s->x, s.x, sizeof(s.x));
    h->s->known_mask = s.known_mask;
    h->s->sp = s.sp;
    h->s->sp_known = s.sp_known;
    h->s->nzcv = s.nzcv;
    h->s->nzcv_known = s.nzcv_known;
    if (r.status || !r.returned)
        halt(h, r.status ? r.status : 4, r.stop, r.missing, r.width);
    if (r.stop != call + 4 || !s.sp_known)
        halt(h, 4, r.stop, r.stop, 0);
}
static void diagnostic(H *h, unsigned capacity) {
    U local = sp(h, capacity ? S(883bc) : S(883a0));
    if (!capacity) {
        set(h, 8, S(cc20));
        set(h, 9, 0x20000);
        pair(h, S(883ac), local, 8, 9);
        set(h, 0, S(cbf5));
        boundary(h, S(883b8), S(94a44));
    }
    pair(h, S(883bc), local + 0x10, 8, 9);
    set(h, 8, 0x258);
    pair(h, S(883c4), local, 19, 8);
    set(h, 0, S(cf00));
    boundary(h, S(883d0), S(94a44));
}
static void mapping(H *h, U caller) {
    set(h, 30, caller + 4);
    set(h, 30, auth(h, 17, S(8829c), UINT64_C(0xd503237f), h->s->x[30], sp(h, S(8829c))));
    h->s->sp -= 0x70;
    U local = h->s->sp;
    pair(h, S(882a4), local + 0x20, 26, 25);
    pair(h, S(882a8), local + 0x30, 24, 23);
    pair(h, S(882ac), local + 0x40, 22, 21);
    pair(h, S(882b0), local + 0x50, 20, 19);
    pair(h, S(882b4), local + 0x60, 29, 30);
    set(h, 29, local + 0x60);
    set(h, 8, S(a53f8));
    ld(h, S(882c4), 9, 8, 0, 8);
    if (h->s->x[9] & 0x20000)
        diagnostic(h, 0);
    set(h, 21, x(h, S(882cc), 2));
    set(h, 19, x(h, S(882d0), 1));
    set(h, 20, x(h, S(882d4), 0));
    ld(h, S(882d8), 8, 8, 0, 8);
    if (h->s->x[8] & 0x400) {
        set(h, 10, S(a5000));
        ld(h, S(882e4), 8, 10, 0x400, 4);
        set(h, 9, (h->s->x[8] + (uint32_t)h->s->x[19]) & UINT64_C(0xffffffff));
        cmp(h, h->s->x[9], 0x259, 32);
        if (h->s->nzcv & 2)
            diagnostic(h, 1);
        wr(h, S(882f4), h->s->x[10] + 0x400, 4, h->s->x[9]);
    }
    set(h, 23, S(a5000));
    ld(h, S(882fc), 22, 23, 0x408, 8);
    set(h, 24, (U)(uint32_t)h->s->x[19] << 14);
    set(h, 25, h->s->x[22] + h->s->x[24]);
    cmp(h, h->s->x[22], h->s->x[25], 64);
    if (!(h->s->nzcv & 2)) {
        do {
            set(h, 0, x(h, S(88310), 22));
            set(h, 1, 2);
            set(h, 2, 0);
            set(h, 3, 9);
            set(h, 4, 3);
            set(h, 5, 1);
            tables(h, S(88328), S(87de4));
            set(h, 22, x(h, S(8832c), 22) + 0x4000);
            cmp(h, h->s->x[22], x(h, S(88330), 25), 64);
        } while (!(h->s->nzcv & 2));
        ld(h, S(88338), 22, 23, 0x408, 8);
    }
    set(h, 8, (U)(uint32_t)x(h, S(8833c), 21) << 3);
    set(h, 9, 3);
    set(h, 9, 0x10003);
    set(h, 8, (uint32_t)h->s->x[9] >> (h->s->x[8] & 31));
    set(h, 4, h->s->x[8] & 0xff);
    set(h, 0, x(h, S(88350), 22));
    set(h, 1, x(h, S(88354), 20));
    set(h, 2, x(h, S(88358), 19));
    set(h, 3, 1);
    tables(h, S(88360), S(8810c));
    ld(h, S(88364), 8, 23, 0x408, 8);
    set(h, 8, h->s->x[8] + x(h, S(88368), 24));
    wr(h, S(8836c), h->s->x[23] + 0x408, 8, h->s->x[8]);
    set(h, 8, S(a7000));
    ld(h, S(88374), 9, 8, 0xe38, 4);
    set(h, 9, (h->s->x[9] + (uint32_t)x(h, S(88378), 19)) & UINT64_C(0xffffffff));
    wr(h, S(8837c), h->s->x[8] + 0xe38, 4, h->s->x[9]);
    set(h, 0, x(h, S(88380), 22));
    lp(h, S(88384), local + 0x60, 29, 30);
    lp(h, S(88388), local + 0x50, 20, 19);
    lp(h, S(8838c), local + 0x40, 22, 21);
    lp(h, S(88390), local + 0x30, 24, 23);
    lp(h, S(88394), local + 0x20, 26, 25);
    h->s->sp = local + 0x70;
    U ret = auth(h, 18, S(8839c), UINT64_C(0xd65f0fff), h->s->x[30], h->s->sp);
    if (ret != caller + 4)
        halt(h, 4, ret, ret, 0);
    h->r->mappings++;
}
static void run(H *h) {
    need(h, S(730a4), 0);
    need(h, S(730a4), 1);
    need(h, S(730a4), 2);
    mapping(h, S(730a4));
    wr(h, S(730a8), x(h, S(730a8), 24) + 0xde8, 8, x(h, S(730a8), 0));
    set(h, 0, x(h, S(730ac), 21));
    set(h, 1, x(h, S(730b0), 20));
    set(h, 2, 0);
    mapping(h, S(730b8));
    wr(h, S(730bc), x(h, S(730bc), 24) + 0xdf0, 8, x(h, S(730bc), 0));
    set(h, 0, x(h, S(730c0), 22));
    set(h, 1, x(h, S(730c4), 23));
    set(h, 2, 0);
    mapping(h, S(730cc));
    wr(h, S(730d0), x(h, S(730d0), 24) + 0xdf8, 8, x(h, S(730d0), 0));
    set(h, 8, 1);
    /* Release publication in the same explicitly single-PE synchronous RAM Bus. */
    wr(h, S(730d8), x(h, S(730d8), 26), 1, h->s->x[8]);
    U local = sp(h, S(730dc));
    lp(h, S(730dc), local + 0xb0, 29, 30);
    lp(h, S(730e0), local + 0xa0, 20, 19);
    lp(h, S(730e4), local + 0x90, 22, 21);
    lp(h, S(730e8), local + 0x80, 24, 23);
    lp(h, S(730ec), local + 0x70, 26, 25);
    lp(h, S(730f0), local + 0x60, 28, 27);
    h->s->sp = local + 0xc0;
    U ret = auth(h, 18, S(730f8), UINT64_C(0xd65f0fff), h->s->x[30], h->s->sp);
    if (ret != S(896b8))
        halt(h, 4, ret, ret, 0);
    h->r->stop = ret;
}
int vm_sptm_entry_slot_cpu_map_reference(const mapper_bus *b, U base, U entry,
                                         const sptm_boot_allocate_state *input,
                                         sptm_entry_slot_cpu_map_result *r,
                                         sptm_boot_allocate_state *out) {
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
        if (entry != base + 0x730a4)
            halt(&h, 4, entry, entry, 0);
        run(&h);
    }
    return (int)r->status;
}

/* New callers retain their H/state/result outside the setjmp function. */
static void execute_mapping_call(H *h, U caller) {
    if (setjmp(h->fault)) return;
    if (caller != S(8a27c)) halt(h, 4, caller, caller, 0);
    mapping(h, caller);
    h->r->stop = caller + 4;
}

int vm_sptm_entry_slot_cpu_map_call_reference(const mapper_bus *b, U base, U caller,
    const sptm_boot_allocate_state *input, sptm_entry_slot_cpu_map_result *r,
    sptm_boot_allocate_state *out) {
    if (!r || !out) return 4;
    memset(r, 0, sizeof(*r));
    if (!input) {
        memset(out, 0, sizeof(*out));
        r->status = 4;
        r->stop = r->missing = caller;
        return 4;
    }
    *out = *input;
    H h = {.up = b, .base = base, .s = out, .r = r};
    h.bus = (mapper_bus){&h, proxy_read, proxy_physical, proxy_write, proxy_action};
    execute_mapping_call(&h, caller);
    return (int)r->status;
}
