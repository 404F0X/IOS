/* Same-main address publication, source words893D0..896A4 plus the actual
 * affine alternatives89C40..89CD8. No words at/after BL896A8 are executed. */
#include "sptm_entry_slot_relocate.h"
#include <string.h>
typedef mapper_word U;
typedef struct {
    const mapper_bus *b;
    U base;
    sptm_boot_allocate_state *s;
    sptm_entry_slot_relocate_result *r;
} H;
static void at(H *h, U pc) { h->r->stop = h->base + pc; }
static int need(H *h, U pc, unsigned n) {
    at(h, pc);
    if ((n < 31 && (h->s->known_mask & (UINT64_C(1) << n))) || (n == 31 && h->s->sp_known) ||
        (n == 32 && h->s->nzcv_known))
        return 1;
    h->r->status = 4;
    h->r->missing = n;
    return 0;
}
static void set(H *h, U pc, unsigned n, U v) {
    at(h, pc);
    h->s->x[n] = v;
    h->s->known_mask |= UINT64_C(1) << n;
}
static int rd(H *h, U pc, U a, unsigned n, unsigned dest) {
    U v = 0;
    at(h, pc);
    if (!h->b || !h->b->read || !h->b->read(h->b->opaque, h->base + pc, a, n, &v)) {
        h->r->status = 1;
        h->r->missing = a;
        h->r->width = n;
        return 0;
    }
    h->r->reads++;
    set(h, pc, dest, n == 4 ? v & UINT64_C(0xffffffff) : v);
    return 1;
}
static int ld(H *h, U pc, unsigned dest, unsigned reg, U off, unsigned n) {
    if (!need(h, pc, reg))
        return 0;
    return rd(h, pc, (reg == 31 ? h->s->sp : h->s->x[reg]) + off, n, dest);
}
static int wr(H *h, U pc, unsigned reg, U off, unsigned src) {
    if (!need(h, pc, reg) || !need(h, pc, src))
        return 0;
    U a = h->s->x[reg] + off;
    at(h, pc);
    if (!h->b || !h->b->write || !h->b->write(h->b->opaque, h->base + pc, a, 8, h->s->x[src])) {
        h->r->status = 2;
        h->r->missing = a;
        h->r->width = 8;
        return 0;
    }
    h->r->writes++;
    return 1;
}
static int add(H *h, U pc, unsigned d, unsigned a, unsigned b, unsigned shift) {
    if (!need(h, pc, a) || !need(h, pc, b))
        return 0;
    set(h, pc, d, h->s->x[a] + (h->s->x[b] << shift));
    return 1;
}
static void flags_sub(H *h, U a, U b, U v) {
    h->s->nzcv =
        ((v >> 63) << 3) | ((U)(v == 0) << 2) | ((U)(a >= b) << 1) | (((a ^ b) & (a ^ v)) >> 63);
    h->s->nzcv_known = 1;
}
static int sub(H *h, U pc, unsigned d, unsigned a, unsigned b, int flags) {
    if (!need(h, pc, a) || !need(h, pc, b))
        return 0;
    U av = h->s->x[a], bv = h->s->x[b], v = av - bv;
    if (d < 31)
        set(h, pc, d, v);
    if (flags)
        flags_sub(h, av, bv, v);
    return 1;
}
static int failed_lookup(H *h, U pc, U word, int move22) {
    if (move22) {
        if (!need(h, pc, 22))
            return 0;
        set(h, pc, 0, h->s->x[22]);
        pc += 4;
    }
    at(h, pc);
    h->r->status = 3;
    h->r->missing = word;
    return 0;
}
/* x8 is the just-loaded W region count. Each iteration consumes the real
 * 24-byte (PA,VA,pages,...) row, preserving every instruction's live values.
 * body: LDUR11, SUBS10, B.LO, LDR12, ADD11, CMP, B.LS, LDR8, ADD0, B.
 * next: ADD9, SUBS8, B.EQ. Failure leaves the original BL unexecuted. */
static int regions(H *h, U adr, U body, U failed, U word, unsigned input, int move22) {
    if (!need(h, adr, 8))
        return 0;
    if (!h->s->x[8])
        return failed_lookup(h, failed, word, move22);
    set(h, adr, 9, h->base + 0xa5a68);
    at(h, adr + 4);
    at(h, adr + 8);
    for (;;) {
        if (!ld(h, body, 11, 9, (U)-8, 8) || !sub(h, body + 4, 10, input, 11, 1))
            return 0;
        at(h, body + 8);
        if (h->s->nzcv & 2) {
            if (!ld(h, body + 12, 12, 9, 8, 4) || !add(h, body + 16, 11, 11, 12, 14) ||
                !sub(h, body + 20, 31, 11, input, 1))
                return 0;
            at(h, body + 24);
            if ((h->s->nzcv & 2) && !(h->s->nzcv & 4)) {
                if (!ld(h, body + 28, 8, 9, 0, 8) || !add(h, body + 32, 0, 10, 8, 0))
                    return 0;
                at(h, body + 36);
                h->r->converted++;
                return 1;
            }
        }
        if (!need(h, body - 12, 9))
            return 0;
        set(h, body - 12, 9, h->s->x[9] + 24);
        if (!need(h, body - 8, 8))
            return 0;
        U old = h->s->x[8];
        set(h, body - 8, 8, old - 1);
        flags_sub(h, old, 1, old - 1);
        at(h, body - 4);
        if (h->s->nzcv & 4)
            return failed_lookup(h, failed, word, move22);
    }
}
/* TBZ-selected linear PA->VA alternative. Its actual caller registers,
 * including x23/x24, remain the source of both base-pointer loads. */
static int affine(H *h, U pc, unsigned input, U adrpc, unsigned dest, U end) {
    if (!ld(h, pc, 8, 23, 0xb40, 8) || !ld(h, pc + 4, 9, 24, 0x220, 8) ||
        !sub(h, pc + 8, 8, input, 8, 0) || !add(h, pc + 12, 0, 8, 9, 0))
        return 0;
    if (adrpc)
        set(h, adrpc, dest, h->base + (dest == 24 ? 0x9c030 : 0x59000));
    if (dest == 24)
        at(h, adrpc + 4);
    at(h, end);
    h->r->converted++;
    return 1;
}
static int flag(H *h, U pc, int *enabled) {
    if (!ld(h, pc, 8, 21, 0, 8))
        return 0;
    at(h, pc + 4);
    *enabled = (h->s->x[8] & 0x100) != 0;
    return 1;
}
int vm_sptm_entry_slot_relocate_reference(const mapper_bus *b, U base, U entry,
                                          const sptm_boot_allocate_state *input,
                                          sptm_entry_slot_relocate_result *r,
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
    if (entry != base + 0x893d0) {
        r->status = 4;
        r->stop = entry;
        r->missing = entry;
        return 4;
    }
    H h = {b, base, out, r};
    int enabled = 0;
#define TRY(x)                                                                                     \
    do {                                                                                           \
        if (!(x))                                                                                  \
            return r->status;                                                                      \
    } while (0)
    TRY(rd(&h, 0x893d0, base + 0x59258, 8, 0));
    TRY(flag(&h, 0x893d4, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x893dc, 8, 27, 0xa58, 4));
        at(&h, 0x893e0);
        TRY(regions(&h, 0x893e4, 0x893fc, 0x89424, 0x9400104d, 0, 0));
    } else
        TRY(affine(&h, 0x89c40, 0, 0, 0, 0x89c50));
    TRY(wr(&h, 0x89428, 20, 0x4e0, 0));

    TRY(flag(&h, 0x8942c, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x89434, 8, 27, 0xa58, 4));
        set(&h, 0x89438, 19, base + 0x59000);
        at(&h, 0x8943c);
        TRY(regions(&h, 0x89440, 0x89458, 0x89480, 0x94001035, 22, 1));
    } else
        TRY(affine(&h, 0x89c54, 22, 0x89c64, 19, 0x89c68));
    TRY(wr(&h, 0x89488, 19, 0x4d0, 0));
    set(&h, 0x8948c, 20, base + 0x5b000);
    TRY(ld(&h, 0x89490, 8, 20, 0x820, 8));
    TRY(ld(&h, 0x89494, 9, 31, 0x20, 8));
    TRY(sub(&h, 0x89498, 19, 25, 9, 0));
    TRY(sub(&h, 0x8949c, 0, 8, 19, 0));
    TRY(flag(&h, 0x894a0, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x894a8, 8, 27, 0xa58, 4));
        set(&h, 0x894ac, 22, base + 0x59000);
        at(&h, 0x894b0);
        TRY(regions(&h, 0x894b4, 0x894cc, 0x894f4, 0x94001019, 0, 0));
    } else
        TRY(affine(&h, 0x89c6c, 0, 0x89c7c, 22, 0x89c80));
    TRY(wr(&h, 0x894f8, 20, 0x820, 0));

    set(&h, 0x894fc, 20, base + 0x59000);
    TRY(ld(&h, 0x89500, 8, 20, 0x4e8, 8));
    TRY(sub(&h, 0x89504, 0, 8, 19, 0));
    TRY(flag(&h, 0x89508, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x89510, 8, 27, 0xa58, 4));
        at(&h, 0x89514);
        TRY(regions(&h, 0x89518, 0x89530, 0x89558, 0x94001000, 0, 0));
    } else
        TRY(affine(&h, 0x89c84, 0, 0, 0, 0x89c94));
    TRY(wr(&h, 0x8955c, 20, 0x4e8, 0));

    set(&h, 0x89560, 20, base + 0x59000);
    TRY(ld(&h, 0x89564, 8, 20, 0xaf0, 8));
    TRY(sub(&h, 0x89568, 0, 8, 19, 0));
    TRY(flag(&h, 0x8956c, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x89574, 8, 27, 0xa58, 4));
        at(&h, 0x89578);
        TRY(regions(&h, 0x8957c, 0x89594, 0x895bc, 0x94000fe7, 0, 0));
    } else
        TRY(affine(&h, 0x89c98, 0, 0, 0, 0x89ca8));
    TRY(wr(&h, 0x895c0, 20, 0xaf0, 0));

    set(&h, 0x895c4, 20, base + 0x58000);
    TRY(ld(&h, 0x895c8, 8, 20, 0x2b8, 8));
    TRY(sub(&h, 0x895cc, 0, 8, 19, 0));
    TRY(flag(&h, 0x895d0, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x895d8, 8, 27, 0xa58, 4));
        at(&h, 0x895dc);
        TRY(regions(&h, 0x895e0, 0x895f8, 0x89620, 0x94000fce, 0, 0));
    } else
        TRY(affine(&h, 0x89cac, 0, 0, 0, 0x89cbc));
    TRY(wr(&h, 0x89624, 20, 0x2b8, 0));

    TRY(ld(&h, 0x89628, 8, 22, 0x218, 8));
    at(&h, 0x8962c);
    TRY(rd(&h, 0x89630, base + 0x59250, 8, 9));
    TRY(sub(&h, 0x89634, 20, 8, 9, 0));
    TRY(sub(&h, 0x89638, 0, 9, 19, 0));
    TRY(flag(&h, 0x8963c, &enabled));
    if (enabled) {
        TRY(ld(&h, 0x89644, 8, 27, 0xa58, 4));
        set(&h, 0x89648, 24, base + 0x9c030);
        at(&h, 0x8964c);
        at(&h, 0x89650);
        TRY(regions(&h, 0x89654, 0x8966c, 0x89694, 0x94000fb1, 0, 0));
    } else
        TRY(affine(&h, 0x89cc0, 0, 0x89cd0, 24, 0x89cd8));
    set(&h, 0x89698, 8, base + 0x59000);
    TRY(wr(&h, 0x8969c, 8, 0x250, 0));
    TRY(add(&h, 0x896a0, 8, 0, 20, 0));
    TRY(wr(&h, 0x896a4, 22, 0x218, 8));
    at(&h, 0x896a8);
    return 0;
#undef TRY
}
