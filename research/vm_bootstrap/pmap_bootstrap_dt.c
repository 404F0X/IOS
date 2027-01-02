/* Original21G93 SecureDT algorithms and pmap caller, with symbolic spills. */
#include "pmap_bootstrap_dt.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const pmap_bootstrap_dt_bus *b;
    pmap_bootstrap_dt_result *r;
    pmap_bootstrap_dt_state s;
    jmp_buf fault;
} H;
static void stop(H *h, unsigned status, U pc, U a, U n) {
    h->r->status = status;
    h->r->stop = pc;
    h->r->missing = a;
    h->r->width = n;
    longjmp(h->fault, 1);
}
static U reg(H *h, unsigned j, U pc) {
    if (h->s.origin[j] || !(h->s.cpu.known_mask >> j & 1)) {
        stop(h, 5, pc, j, 8);
    }
    return h->s.cpu.x[j];
}
static void set(H *h, unsigned j, U v) {
    h->s.cpu.x[j] = v;
    h->s.cpu.known_mask |= UINT64_C(1) << j;
    h->s.origin[j] = 0;
}
static U rawread(H *h, U pc, U a, unsigned n, U *origin) {
    U v = 0;
    *origin = 0;
    if (!h->b || !h->b->read || !h->b->read(h->b->opaque, pc, a, n, &v, origin)) {
        stop(h, 1, pc, a, n);
    }
    h->r->reads++;
    return n < 8 ? v & ((UINT64_C(1) << (8 * n)) - 1) : v;
}
static U rd(H *h, U pc, U a, unsigned n) {
    U o = 0, v = rawread(h, pc, a, n, &o);
    if (o) {
        stop(h, 5, pc, o, n);
    }
    return v;
}
static void rawwrite(H *h, U pc, U a, unsigned n, U v, U origin) {
    if (n < 8) {
        v &= (UINT64_C(1) << (8 * n)) - 1;
    }
    if (!h->b || !h->b->write || !h->b->write(h->b->opaque, pc, a, n, v, origin)) {
        stop(h, 2, pc, a, n);
    }
    h->r->writes++;
}
static void wr(H *h, U pc, U a, unsigned n, U v) { rawwrite(h, pc, a, n, v, 0); }
static void save(H *h, U pc, U a, unsigned i, unsigned j) {
    rawwrite(h, pc, a, 8, h->s.cpu.x[i], h->s.origin[i]);
    rawwrite(h, pc, a + 8, 8, h->s.cpu.x[j], h->s.origin[j]);
}
static void loadreg(H *h, U pc, U a, unsigned j) {
    U o = 0, v = rawread(h, pc, a, 8, &o);
    if (o == UINT64_MAX) {
        stop(h, 5, pc, o, 8);
    }
    h->s.cpu.x[j] = v;
    h->s.origin[j] = o;
    if (o) {
        h->s.cpu.known_mask &= ~(UINT64_C(1) << j);
    } else {
        h->s.cpu.known_mask |= UINT64_C(1) << j;
    }
}
static void restore(H *h, U pc, U a, unsigned i, unsigned j) {
    loadreg(h, pc, a, i);
    loadreg(h, pc, a + 8, j);
}
static void save6(H *h, U pc, U sp, U off) {
    for (unsigned i = 0; i < 5; i++) {
        save(h, pc + i * 4, sp + off + i * 16, 28 - 2 * i, 27 - 2 * i);
    }
    save(h, pc + 20, sp + off + 80, 29, 30);
}
static void restore6(H *h, U pc, U sp, U top) {
    restore(h, pc, sp + top, 29, 30);
    for (unsigned i = 0; i < 5; i++) {
        restore(h, pc + 4 + i * 4, sp + top - 16 - i * 16, 20 + 2 * i, 19 + 2 * i);
    }
}
static void cmp(H *h, U a, U b, unsigned n) {
    U m = n == 32 ? UINT32_MAX : UINT64_MAX, s = UINT64_C(1) << (n - 1);
    a &= m;
    b &= m;
    U v = (a - b) & m;
    h->s.cpu.nzcv =
        (v & s ? 8 : 0) | (!v ? 4 : 0) | (a >= b ? 2 : 0) | (((a ^ b) & (a ^ v) & s) ? 1 : 0);
    h->s.cpu.nzcv_known = 1;
}
static U add(H *h, U a, U b) {
    U v = a + b;
    h->s.cpu.nzcv =
        (v >> 63 ? 8 : 0) | (!v ? 4 : 0) | (v < a ? 2 : 0) | ((~(a ^ b) & (a ^ v)) >> 63);
    h->s.cpu.nzcv_known = 1;
    return v;
}
static U action(H *h, unsigned kind, U pc, U word) {
    U v = h->s.cpu.sp, lr = reg(h, 30, pc);
    if (!h->s.cpu.sp_known) {
        stop(h, 5, pc, 31, 8);
    }
    if (!h->b || !h->b->action || !h->b->action(h->b->opaque, kind, pc, lr, &v)) {
        stop(h, 3, pc, word, 0);
    }
    h->r->actions++;
    return v;
}
static void pac(H *h, U pc) { set(h, 30, action(h, 17, pc, UINT64_C(0xd503237f))); }
static void retab(H *h, U pc, U expected) {
    U to = action(h, 18, pc, UINT64_C(0xd65f0fff));
    if (to != expected) {
        stop(h, 4, to, to, 0);
    }
    h->r->retab_returns++;
}
static void plain(H *h, U pc, U expected) {
    U to = reg(h, 30, pc);
    if (to != expected) {
        stop(h, 4, to, to, 0);
    }
    h->r->plain_returns++;
}
static void bounds(H *h, U v, U lo, U hi, U pc) {
    if (v < lo || v > hi) {
        stop(h, 3, pc, 0, 0);
    }
}
static void strings(H *h, U expected) {
    U *x = h->s.cpu.x;
    for (;;) {
        set(h, 10, rd(h, K(8125b8c), reg(h, 0, K(8125b8c)), 1));
        set(h, 8, (uint32_t)(int32_t)(int8_t)x[10]);
        set(h, 9, rd(h, K(8125b94), reg(h, 1, K(8125b94)), 1));
        cmp(h, x[10], x[9], 32);
        if (x[10] != x[9]) {
            set(h, 9, (uint32_t)(int32_t)(int8_t)x[9]);
            set(h, 0, (uint32_t)(x[8] - x[9]));
            break;
        }
        set(h, 1, x[1] + 1);
        set(h, 0, x[0] + 1);
        if (!(uint32_t)x[8]) {
            set(h, 0, 0);
            break;
        }
    }
    plain(h, x[0] ? K(8125bbc) : K(8125bb0), expected);
}
static void skip(H *h, U expected) {
    U *x = h->s.cpu.x;
    pac(h, K(8700c70));
    h->s.cpu.sp -= 0x30;
    U sp = h->s.cpu.sp;
    save(h, K(8700c78), sp + 0x20, 29, 30);
    set(h, 29, sp + 0x20);
    if (reg(h, 0, K(8700c80))) {
        set(h, 8, x[0]);
        set(h, 9, K(7ad5000));
        set(h, 10, rd(h, K(8700c8c), x[9] + 0x3d8, 8));
        set(h, 9, K(7ad5000));
        set(h, 11, rd(h, K(8700c94), x[9] + 0x3e8, 8));
        set(h, 0, x[0] + 8);
        cmp(h, x[0], x[10], 64);
        if (x[0] >= x[10]) {
            cmp(h, x[11], x[0], 64);
        } else {
            h->s.cpu.nzcv = 0;
        }
        bounds(h, x[0], x[10], x[11], K(8700d50));
        set(h, 8, rd(h, K(8700ca8), x[8], 4));
        if (!x[8]) {
            set(h, 0, 0);
        } else {
            do {
                set(h, 12, x[0] + 36);
                cmp(h, x[12], x[10], 64);
                if (x[12] >= x[10]) {
                    cmp(h, x[11], x[12], 64);
                } else {
                    h->s.cpu.nzcv = 0;
                }
                bounds(h, x[12], x[10], x[11], K(8700d08));
                set(h, 12, rd(h, K(8700cc0), x[0] + 32, 4));
                U before = x[0], len = x[12];
                set(h, 12, add(h, before, len));
                set(h, 14, x[12] < before);
                before = x[12];
                set(h, 12, add(h, before, 39));
                set(h, 13, x[12] < before);
                if (x[14] || x[13]) {
                    stop(h, 3, K(8700d2c), 0, 0);
                }
                set(h, 0, x[12] & ~UINT64_C(3));
                U old = x[8];
                set(h, 8, (uint32_t)(old - 1));
                cmp(h, old, 1, 32);
            } while (x[8]);
            cmp(h, x[10], x[0], 64);
            if (x[10] <= x[0]) {
                cmp(h, x[11], x[0], 64);
            } else {
                h->s.cpu.nzcv = 0;
            }
            bounds(h, x[0], x[10], x[11], K(8700d50));
        }
    }
    restore(h, K(8700cfc), sp + 0x20, 29, 30);
    h->s.cpu.sp += 0x30;
    retab(h, K(8700d04), expected);
    h->r->skip_returns++;
}
/* Actual8700F14 recursively advances past one complete sibling subtree.
 * All saved values, including symbolic caller registers, remain typed. */
static void skip_tree(H *h, U expected) {
    U *x = h->s.cpu.x;
    pac(h, K(8700f14));
    h->s.cpu.sp -= 0x40;
    U sp = h->s.cpu.sp;
    save(h, K(8700f1c), sp + 0x20, 20, 19);
    save(h, K(8700f20), sp + 0x30, 29, 30);
    set(h, 29, sp + 0x30);
    set(h, 8, K(7ad5000));
    set(h, 10, rd(h, K(8700f2c), x[8] + 0x3d8, 8));
    set(h, 9, K(7ad5000));
    set(h, 11, rd(h, K(8700f34), x[9] + 0x3e8, 8));
    set(h, 8, reg(h, 0, K(8700f38)) + 8);
    cmp(h, x[8], x[10], 64);
    if (x[8] >= x[10]) {
        cmp(h, x[11], x[8], 64);
    } else {
        h->s.cpu.nzcv = 0;
    }
    bounds(h, x[8], x[10], x[11], K(8700f84));
    set(h, 19, x[0]);
    set(h, 30, K(8700f50));
    skip(h, K(8700f50));
    if (x[0]) {
        set(h, 8, rd(h, K(8700f54), x[19] + 4, 4));
        if (x[8]) {
            set(h, 20, 0);
            do {
                set(h, 30, K(8700f64));
                skip_tree(h, K(8700f64));
                set(h, 20, (uint32_t)(x[20] + 1));
                set(h, 8, rd(h, K(8700f68), x[19] + 4, 4));
                cmp(h, x[20], x[8], 32);
            } while ((uint32_t)x[20] < (uint32_t)x[8]);
        }
    }
    restore(h, K(8700f74), sp + 0x30, 29, 30);
    restore(h, K(8700f78), sp + 0x20, 20, 19);
    h->s.cpu.sp += 0x40;
    retab(h, K(8700f80), expected);
    h->r->skip_returns++;
}
static void property(H *h, U expected) {
    U *x = h->s.cpu.x;
    pac(h, K(8700d6c));
    h->s.cpu.sp -= 0x80;
    U sp = h->s.cpu.sp;
    save6(h, K(8700d74), sp, 0x20);
    set(h, 29, sp + 0x70);
    if (!reg(h, 0, K(8700d90))) {
        set(h, 0, UINT32_MAX);
        goto done;
    }
    set(h, 22, reg(h, 4, K(8700d94)));
    set(h, 24, x[0]);
    set(h, 19, x[0] + 8);
    cmp(h, x[19], x[4], 64);
    if (x[19] < x[4]) {
        stop(h, 3, K(8700f10), 0, 0);
    }
    set(h, 25, reg(h, 5, K(8700da8)) + x[22]);
    cmp(h, x[25], x[19], 64);
    if (x[25] < x[19]) {
        stop(h, 3, K(8700f10), 0, 0);
    }
    set(h, 8, rd(h, K(8700db4), x[24], 4));
    if (!x[8]) {
        set(h, 0, UINT32_MAX);
        goto done;
    }
    set(h, 20, reg(h, 3, K(8700dbc)));
    set(h, 21, reg(h, 2, K(8700dc0)));
    set(h, 23, reg(h, 1, K(8700dc4)));
    set(h, 26, 0);
    for (;;) {
        cmp(h, x[19], x[22], 64);
        if (x[19] < x[22]) {
            stop(h, 3, K(8700e94), 0, 0);
        }
        cmp(h, x[25], x[19], 64);
        if (x[25] < x[19]) {
            stop(h, 3, K(8700e94), 0, 0);
        }
        set(h, 8, x[19] + 36);
        cmp(h, x[8], x[22], 64);
        if (x[8] < x[22]) {
            stop(h, 3, K(8700eb4), 0, 0);
        }
        cmp(h, x[25], x[8], 64);
        if (x[25] < x[8]) {
            stop(h, 3, K(8700eb4), 0, 0);
        }
        U before = x[19];
        set(h, 27, add(h, before, 36));
        set(h, 10, x[27] < before);
        set(h, 8, rd(h, K(8700df8), x[19] + 32, 4));
        before = x[8];
        set(h, 8, add(h, before, x[27]));
        set(h, 9, x[8] < before);
        if (x[10] || x[9]) {
            stop(h, 3, K(8700eb8), 0, 0);
        }
        cmp(h, x[8], x[22], 64);
        if (x[8] < x[22]) {
            stop(h, 3, K(8700ec4), 0, 0);
        }
        cmp(h, x[8], x[25], 64);
        if (x[8] > x[25]) {
            stop(h, 3, K(8700ec4), 0, 0);
        }
        set(h, 0, x[19]);
        set(h, 1, x[23]);
        set(h, 30, K(8700e28));
        strings(h, K(8700e28));
        if (!(uint32_t)x[0]) {
            wr(h, K(8700e80), x[21], 8, x[27]);
            set(h, 8, rd(h, K(8700e84), x[19] + 32, 4));
            wr(h, K(8700e88), x[20], 4, x[8]);
            set(h, 0, 1);
            break;
        }
        set(h, 8, rd(h, K(8700e2c), x[19] + 32, 4));
        before = x[19];
        set(h, 8, add(h, before, x[8]));
        set(h, 10, x[8] < before);
        before = x[8];
        set(h, 8, add(h, before, 39));
        set(h, 9, x[8] < before);
        if (x[10] || x[9]) {
            stop(h, 3, K(8700eec), 0, 0);
        }
        set(h, 19, x[8] & ~UINT64_C(3));
        set(h, 26, (uint32_t)(x[26] + 1));
        set(h, 8, rd(h, K(8700e50), x[24], 4));
        cmp(h, x[26], x[8], 32);
        if (x[26] >= x[8]) {
            set(h, 0, UINT32_MAX);
            break;
        }
    }
done:
    restore6(h, K(8700e60), sp, 0x70);
    h->s.cpu.sp += 0x80;
    retab(h, K(8700e7c), expected);
    h->r->property_returns++;
}
static void lookup(H *h, U expected) {
    U *x = h->s.cpu.x;
    pac(h, K(8700a50));
    h->s.cpu.sp -= 0xe0;
    U sp = h->s.cpu.sp;
    save6(h, K(8700a58), sp, 0x80);
    set(h, 29, sp + 0xd0);
    set(h, 8, K(ab4d000));
    set(h, 8, rd(h, K(8700a7c), x[8], 8));
    wr(h, K(8700a80), x[29] - 0x58, 8, x[8]);
    h->s.cpu.q[0] = h->s.cpu.q[1] = 0;
    h->s.q_known_mask |= 1;
    for (unsigned j = 0; j < 4; j++) {
        wr(h, K(8700a88), sp + 0x50 + j * 8, 8, 0);
    }
    for (unsigned j = 0; j < 4; j++) {
        wr(h, K(8700a8c), sp + 0x30 + j * 8, 8, 0);
    }
    set(h, 8, K(7ad5000));
    set(h, 8, rd(h, K(8700a94), x[8] + 0x3f0, 4));
    if (!x[8]) {
        goto absent;
    }
    set(h, 25, K(7ad5000));
    set(h, 8, rd(h, K(8700aa0), x[25] + 0x3d8, 8));
    cmp(h, reg(h, 0, K(8700aa4)), 0, 64);
    set(h, 21, x[0] ? x[0] : x[8]);
    set(h, 24, K(7ad5000));
    set(h, 9, rd(h, K(8700ab0), x[24] + 0x3e8, 8));
    cmp(h, x[21], x[8], 64);
    if (x[21] >= x[8]) {
        cmp(h, x[9], x[21], 64);
    } else {
        h->s.cpu.nzcv = 0;
    }
    bounds(h, x[21], x[8], x[9], K(8700c4c));
    set(h, 19, reg(h, 2, K(8700ac0)));
    set(h, 20, reg(h, 1, K(8700ac4)));
    set(h, 8, rd(h, K(8700ac8), x[1], 1));
    cmp(h, x[8], 47, 32);
    if (x[8] == 47) {
        set(h, 20, x[20] + 1);
        set(h, 8, rd(h, K(8700ad4), x[20], 1));
        if (!x[8]) {
            goto found;
        }
    }
    set(h, 26, sp + 0x30);
    set(h, 22, K(70afc9f));
    for (;;) {
        set(h, 8, 0);
        set(h, 9, rd(h, K(8700aec), x[20] + x[8], 1));
        while (x[9]) {
            cmp(h, x[9], 47, 32);
            if (x[9] == 47) {
                set(h, 9, x[20] + x[8]);
                set(h, 20, x[9] + 1);
                set(h, 9, x[26] + x[8]);
                goto component;
            }
            cmp(h, x[8], 63, 64);
            if (x[8] == 63) {
                set(h, 9, sp + 0x30);
                set(h, 20, x[20] + x[8]);
                goto component;
            }
            wr(h, K(8700b04), x[26] + x[8], 1, x[9]);
            set(h, 8, x[8] + 1);
            set(h, 9, rd(h, K(8700b0c), x[20] + x[8], 1));
        }
        set(h, 9, x[26] + x[8]);
        set(h, 20, x[20] + x[8]);
component:
        wr(h, K(8700b34), x[9], 1, 0);
        set(h, 8, rd(h, K(8700b38), sp + 0x30, 1));
        if (!x[8]) {
            set(h, 8, rd(h, K(8700bdc), x[20], 1));
            if (!x[8]) {
                goto found;
            }
            goto absent;
        }
        wr(h, K(8700b40), sp + 0x28, 8, 0);
        set(h, 9, rd(h, K(8700b44), x[25] + 0x3d8, 8));
        set(h, 10, rd(h, K(8700b48), x[24] + 0x3e8, 8));
        set(h, 8, x[21] + 8);
        cmp(h, x[8], x[9], 64);
        if (x[8] >= x[9]) {
            cmp(h, x[10], x[8], 64);
        } else {
            h->s.cpu.nzcv = 0;
        }
        bounds(h, x[8], x[9], x[10], K(8700c30));
        set(h, 8, rd(h, K(8700b5c), x[21] + 4, 4));
        if (!x[8]) {
            goto absent;
        }
        set(h, 0, x[21]);
        set(h, 30, K(8700b6c));
        skip(h, K(8700b6c));
        set(h, 23, x[0]);
        set(h, 27, 1);
        for (;;) {
            set(h, 4, rd(h, K(8700b74), x[25] + 0x3d8, 8));
            set(h, 8, rd(h, K(8700b78), x[24] + 0x3e8, 8));
            set(h, 5, x[8] - x[4]);
            set(h, 2, sp + 0x28);
            set(h, 3, sp + 0x24);
            set(h, 0, x[23]);
            set(h, 1, x[22]);
            set(h, 30, K(8700b94));
            property(h, K(8700b94));
            cmp(h, x[0], 1, 32);
            if ((uint32_t)x[0] != 1) {
                goto absent;
            }
            set(h, 0, rd(h, K(8700b9c), sp + 0x28, 8));
            set(h, 1, sp + 0x30);
            set(h, 30, K(8700ba8));
            strings(h, K(8700ba8));
            if (!(uint32_t)x[0]) {
                set(h, 0, UINT32_MAX);
                set(h, 21, x[23]);
                if (x[23]) {
                    break;
                }
                goto done;
            }
            set(h, 8, rd(h, K(8700bac), x[21] + 4, 4));
            cmp(h, x[27], x[8], 64);
            if (x[27] >= x[8]) {
                goto absent;
            }
            set(h, 0, x[23]);
            set(h, 30, K(8700bc0));
            skip_tree(h, K(8700bc0));
            set(h, 23, x[0]);
            set(h, 27, x[27] + 1);
        }
    }
found:
    wr(h, K(8700c20), x[19], 8, x[21]);
    set(h, 0, 1);
    goto done;
absent:
    set(h, 0, UINT32_MAX);
done:
    set(h, 8, rd(h, K(8700be8), x[29] - 0x58, 8));
    set(h, 9, K(ab4d000));
    set(h, 9, rd(h, K(8700bf4), x[9], 8));
    cmp(h, x[9], x[8], 64);
    if (x[9] != x[8]) {
        stop(h, 4, K(7fc826c), K(7fc826c), 0);
    }
    restore6(h, K(8700c00), sp, 0xd0);
    h->s.cpu.sp += 0xe0;
    retab(h, K(8700c1c), expected);
    h->r->lookup_value = x[0];
    h->r->lookup_returns++;
}
static void caller(H *h) {
    U *x = h->s.cpu.x;
    U sp = h->s.cpu.sp;
    set(h, 19, rd(h, K(814cc9c), sp + 0x28, 8));
    set(h, 20, K(7ad5000));
    set(h, 21, K(7ad5000));
    static const U rootpc[] = {K(814cca4), K(814ccf0), K(814cd38)},
                   endpc[] = {K(814ccac), K(814ccf4), K(814cd3c)},
                   key[] = {K(705b072), K(705b0b6), K(705b104)},
                   ret[] = {K(814cccc), K(814cd14), K(814cd5c)},
                   unsupported[] = {K(814ccd4), K(814cd1c), K(814cd64)};
    for (unsigned j = 0; j < 3; j++) {
        set(h, 4, rd(h, rootpc[j], x[20] + 0x3d8, 8));
        set(h, 8, rd(h, endpc[j], x[21] + 0x3e8, 8));
        set(h, 5, x[8] - x[4]);
        set(h, 1, key[j]);
        set(h, 2, sp + 0x20);
        set(h, 3, sp + 0x1c);
        set(h, 0, x[19]);
        set(h, 30, ret[j]);
        property(h, ret[j]);
        cmp(h, x[0], 1, 32);
        if ((uint32_t)x[0] == 1) {
            stop(h, 3, unsupported[j], 0, 0);
        }
    }
    restore(h, K(814cd80), sp + 0x50, 29, 30);
    restore(h, K(814cd84), sp + 0x40, 20, 19);
    restore(h, K(814cd88), sp + 0x30, 22, 21);
    h->s.cpu.sp += 0x60;
    retab(h, K(814cd90), K(814ca78));
    set(h, 0, K(7a64c80));
    set(h, 1, K(7a64c88));
    set(h, 30, K(814ca8c));
    set(h, 8, x[0]);
    set(h, 0, 2);
    if (!x[8] || !x[1]) {
        stop(h, 3, K(8727344), 0, 0);
    }
    set(h, 0, 0);
    set(h, 9, K(7ad6000));
    set(h, 9, rd(h, K(8727330), x[9] + 0x4d0, 8));
    wr(h, K(8727334), x[8], 8, x[9]);
    h->r->io_ranges = x[9];
    set(h, 8, K(7ad6000));
    set(h, 8, rd(h, K(872733c), x[8] + 0x4d8, 4));
    wr(h, K(8727340), x[1], 4, x[8]);
    h->r->io_count = x[8];
    plain(h, K(8727344), K(814ca8c));
    set(h, 20, K(79d9000));
    set(h, 8, rd(h, K(814ca90), x[20] + 0xe8, 8));
    set(h, 8, x[8] + 1);
    set(h, 19, x[8] & ~UINT64_C(1));
    wr(h, K(814ca9c), x[20] + 0xe8, 8, x[19]);
    wr(h, K(814caa0), h->s.cpu.sp + 0x18, 8, 0);
    set(h, 1, h->s.cpu.sp + 0x18);
    set(h, 0, x[19]);
    set(h, 30, K(814cab0));
    h->r->pending = (service_table_call){.pc = K(814caac),
                                         .target = K(8726c8c),
                                         .return_pc = K(814cab0),
                                         .arguments = {x[0], x[1]},
                                         .defined_argument_mask = 3};
    stop(h, 4, K(8726c8c), K(8726c8c), 0);
}
/* H belongs to the caller of setjmp, so all mutated state remains defined
 * after longjmp. The automatic pointer itself is never modified. */
static void execute(H *h, U entry, int service_only) {
    if (!setjmp(h->fault)) {
        for (unsigned j = 0; j < 31; j++) {
            if (((h->s.cpu.known_mask >> j) & 1) != (h->s.origin[j] == 0)) {
                stop(h, 5, entry, j, 8);
            }
        }
        if (!service_only) {
            lookup(h, K(814cc9c));
            caller(h);
            return;
        }
        U lr = reg(h, 30, entry);
        if (entry == K(8700a50))
            lookup(h, lr);
        else
            property(h, lr);
        h->r->stop = lr;
        h->r->returned = 1;
        h->r->value = h->s.cpu.x[0];
    }
}
static int run_dt(const pmap_bootstrap_dt_bus *b, U entry, const pmap_bootstrap_dt_state *input,
                  pmap_bootstrap_dt_result *r, pmap_bootstrap_dt_state *out, int service_only) {
    if (!r) {
        return 4;
    }
    memset(r, 0, sizeof(*r));
    H h = {.b = b, .r = r};
    if (input) {
        h.s = *input;
    }
    if (!input || (entry != K(8700a50) && !(service_only && entry == K(8700d6c)))) {
        r->status = 4;
        r->stop = entry;
        r->missing = entry;
    } else {
        execute(&h, entry, service_only);
    }
    h.s.cpu.q_known = (h.s.q_known_mask == UINT64_C(0xffffffff));
    if (out) {
        *out = h.s;
    }
    return (int)r->status;
}

int vm_pmap_bootstrap_dt_reference(const pmap_bootstrap_dt_bus *b, U entry,
                                   const pmap_bootstrap_dt_state *input,
                                   pmap_bootstrap_dt_result *r, pmap_bootstrap_dt_state *out) {
    return run_dt(b, entry, input, r, out, 0);
}

int vm_pmap_bootstrap_dt_service(const pmap_bootstrap_dt_bus *b, U entry,
                                 const pmap_bootstrap_dt_state *input,
                                 pmap_bootstrap_dt_result *r, pmap_bootstrap_dt_state *out) {
    return run_dt(b, entry, input, r, out, 1);
}
