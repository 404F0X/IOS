/* Finite, PC-aware C reconstruction of SPTM's real post-GXF startup.
 * The normal algorithm is: configure counter routing/current translation;
 * validate six protected intervals; verify selected core/cluster CTRR/CTXR
 * banks; finalize GXF vectors/config; lock CTXR; publish CPU.started.
 * Each case below is a fixed source instruction, never a trace or decoder.
 * Its comment contains the independently payload-checked original word.
 * Dependencies remain Bus operations on the caller's existing resources.
 */
#include "sptm_post_guard.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_post_guard_result *result;
    sptm_post_guard_state state;
    U base, pc, boundary, produced[31];
    struct { U address; unsigned known, present; } saved[4];
    jmp_buf fault;
} H;

static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    longjmp(h->fault, 1);
}

static U reg(H *h, unsigned n) {
    if (n == 32) return 0; /* XZR/WZR, never SP. */
    if (n == 31) {
        if (!h->state.sp_known) halt(h, 5, h->pc, 31, 8);
        return h->state.sp;
    }
    if (!(h->state.known_mask & (UINT64_C(1) << n)))
        halt(h, 5, h->pc, n, 8);
    return h->state.x[n];
}

static void set(H *h, unsigned n, U value) {
    if (n == 32) return;
    if (n == 31) {
        h->state.sp = value;
        h->state.sp_known = 1;
        return;
    }
    h->state.x[n] = value;
    h->state.known_mask |= UINT64_C(1) << n;
    h->produced[n] = UINT64_MAX;
}

/* Register copies, unlike arithmetic/address consumption, preserve opaque
 * carriers. Only a 64-bit register copy occurs in this finite body. */
static void copy(H *h, unsigned to, unsigned from) {
    if (from >= 31 || to >= 31) { set(h, to, reg(h, from)); return; }
    h->state.x[to] = h->state.x[from];
    h->state.known_mask = (h->state.known_mask & ~(UINT64_C(1) << to)) |
        (((h->state.known_mask >> from) & 1) << to);
    h->produced[to] = h->produced[from];
}

static void movk(H *h, unsigned n, U immediate, unsigned shift) {
    U mask = UINT64_C(0xffff) << shift;
    h->state.x[n] = (h->state.x[n] & ~mask) | ((immediate << shift) & mask);
    h->produced[n] |= mask;
    if (h->produced[n] == UINT64_MAX) h->state.known_mask |= UINT64_C(1) << n;
}

static U read_value(H *h, U address, unsigned width) {
    U value = 0;
    if (!h->bus || !h->bus->read ||
        !h->bus->read(h->bus->opaque, h->pc, address, width, &value))
        halt(h, 1, h->pc, address, width);
    h->result->reads++;
    return width == 8 ? value : value & ((UINT64_C(1) << (width * 8)) - 1);
}

static void write_value(H *h, U address, unsigned width, U value) {
    if (width != 8) value &= (UINT64_C(1) << (width * 8)) - 1;
    if (!h->bus || !h->bus->write ||
        !h->bus->write(h->bus->opaque, h->pc, address, width, value))
        halt(h, 2, h->pc, address, width);
    h->result->writes++;
}

static U carrier(H *h, unsigned n) {
    return n == 32 ? 0 : n == 31 ? reg(h, n) : h->state.x[n];
}

static void save_slot(H *h, U address, unsigned n) {
    unsigned i = n == 20 ? 0 : n == 19 ? 1 : n == 29 ? 2 : 3;
    h->saved[i].address = address;
    h->saved[i].known = n == 32 ? 1 : (unsigned)(h->state.known_mask >> n & 1);
    h->saved[i].present = 1;
}

static void store_pair(H *h, U address, unsigned a, unsigned b) {
    write_value(h, address, 8, carrier(h, a));
    if (h->pc == h->base + 0x75308 || h->pc == h->base + 0x7530c)
        save_slot(h, address, a);
    write_value(h, address + 8, 8, carrier(h, b));
    if (h->pc == h->base + 0x75308 || h->pc == h->base + 0x7530c)
        save_slot(h, address + 8, b);
}

static void restore_slot(H *h, U address, unsigned n) {
    for (unsigned i = 0; i < 4; ++i)
        if (h->saved[i].present && h->saved[i].address == address) {
            if (!h->saved[i].known) {
                h->state.known_mask &= ~(UINT64_C(1) << n);
                h->produced[n] = 0;
            }
            return;
        }
}

static void load_pair(H *h, U address, unsigned a, unsigned b) {
    U first = read_value(h, address, 8);
    U second = read_value(h, address + 8, 8);
    set(h, a, first);
    set(h, b, second);
    restore_slot(h, address, a);
    restore_slot(h, address + 8, b);
}

static U action(H *h, unsigned kind, U word, U operand, U initial_output) {
    U value = initial_output;
    h->result->actions++;
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->pc, operand, &value))
        halt(h, 3, h->pc, word, 0);
    return value;
}

static void compare(H *h, U a, U b, unsigned bits, unsigned addition) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX;
    U sign = UINT64_C(1) << (bits - 1);
    a &= mask; b &= mask;
    U value = addition ? (a + b) & mask : (a - b) & mask;
    U carry = addition ? (bits == 32 ? a + b > mask : value < a) : a >= b;
    U overflow = addition ? ~(a ^ b) & (a ^ value) : (a ^ b) & (a ^ value);
    h->state.nzcv = (value & sign ? 8 : 0) | (!value ? 4 : 0) |
                    (carry ? 2 : 0) | (overflow & sign ? 1 : 0);
    h->state.nzcv_known = 1;
}

enum { EQ, NE, HS, HI };
static unsigned condition(H *h, unsigned code) {
    if (!h->state.nzcv_known) halt(h, 5, h->pc, 32, 4);
    U f = h->state.nzcv;
    switch (code) {
        case EQ: return (f & 4) != 0;
        case NE: return (f & 4) == 0;
        case HS: return (f & 2) != 0;
        default: return (f & 6) == 2; /* HI */
    }
}

static void pending(H *h, U target) {
    service_table_call *p = &h->result->pending;
    *p = (service_table_call){.pc = h->pc, .target = target,
                            .return_pc = h->pc + 4,
                            .defined_argument_mask = h->state.known_mask & 255};
    memcpy(p->arguments, h->state.x, sizeof(p->arguments));
    halt(h, 4, target, target, 0);
}

/* Complete finite counter/CTRR validator, diagnostic wrappers, GXF
 * finalizer, and CTXR finalizer. Branches preserve the actual inner PC. */
static void run(H *h) {
    for (;;) {
        if (h->pc == h->base + 0x74fb8 ||
            (h->boundary && h->pc == h->boundary))
            halt(h, 0, h->pc, 0, 0);
        U next = h->pc + 4;
        switch (h->pc - h->base) {
            case 0x6b8b0: { /* B0FFFFA2 adrp x2, #S+60000 */
                set(h, 2, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xffffffffffff5000)));
                break;
            }
            case 0x6b8b4: { /* 910FE042 add x2, x2, #0x3f8 */
                set(h, 2, (reg(h, 2) + UINT64_C(0x3f8)));
                break;
            }
            case 0x6b8b8: { /* D51EF822 msr s3_6_c15_c8_1, x2 */
                (void)action(h, 13, UINT64_C(0xd51ef822), reg(h, 2), 0);
                break;
            }
            case 0x6b8bc: { /* B0FFFFC2 adrp x2, #S+64000 */
                set(h, 2, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xffffffffffff9000)));
                break;
            }
            case 0x6b8c0: { /* 91000042 add x2, x2, #0 */
                set(h, 2, (reg(h, 2) + UINT64_C(0x0)));
                break;
            }
            case 0x6b8c4: { /* D51EFA42 msr s3_6_c15_c10_2, x2 */
                (void)action(h, 13, UINT64_C(0xd51efa42), reg(h, 2), 0);
                break;
            }
            case 0x6b8c8: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x6b8cc: { /* F2E00000 movk x0, #0, lsl #48 */
                movk(h, 0, UINT64_C(0x0), 48);
                break;
            }
            case 0x6b8d0: { /* F2C00000 movk x0, #0, lsl #32 */
                movk(h, 0, UINT64_C(0x0), 32);
                break;
            }
            case 0x6b8d4: { /* F2A00000 movk x0, #0, lsl #16 */
                movk(h, 0, UINT64_C(0x0), 16);
                break;
            }
            case 0x6b8d8: { /* F28005A0 movk x0, #0x2d */
                movk(h, 0, UINT64_C(0x2d), 0);
                break;
            }
            case 0x6b8dc: { /* D51EF140 msr s3_6_c15_c1_2, x0 */
                (void)action(h, 13, UINT64_C(0xd51ef140), reg(h, 0), 0);
                break;
            }
            case 0x6b8e0: { /* D65F03C0 ret  */
                next = reg(h, 30);
                break;
            }
            case 0x74fa4: { /* AA1303E0 mov x0, x19 */
                copy(h, 0, 19);
                break;
            }
            case 0x74fa8: { /* 940000D6 bl #S+75300 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x75300));
                break;
            }
            case 0x74fac: { /* 94000642 bl #S+768b4 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x768b4));
                break;
            }
            case 0x74fb0: { /* 52800028 mov w8, #1 */
                set(h, 8, (uint32_t)(UINT64_C(0x1)));
                break;
            }
            case 0x74fb4: { /* 39000668 strb w8, [x19, #1] */
                write_value(h, (reg(h, 19) + UINT64_C(0x1)), 1, carrier(h, 8));
                break;
            }
            case 0x75300: { /* D503237F pacibsp  */
                set(h, 30, action(h, 17, UINT64_C(0xd503237f), reg(h, 30), reg(h, 31)));
                break;
            }
            case 0x75304: { /* D10143FF sub sp, sp, #0x50 */
                set(h, 31, (reg(h, 31) - UINT64_C(0x50)));
                break;
            }
            case 0x75308: { /* A9034FF4 stp x20, x19, [sp, #0x30] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x30)), 20, 19);
                break;
            }
            case 0x7530c: { /* A9047BFD stp x29, x30, [sp, #0x40] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x40)), 29, 30);
                break;
            }
            case 0x75310: { /* 910103FD add x29, sp, #0x40 */
                set(h, 29, (reg(h, 31) + UINT64_C(0x40)));
                break;
            }
            case 0x75314: { /* 52800068 mov w8, #3 */
                set(h, 8, (uint32_t)(UINT64_C(0x3)));
                break;
            }
            case 0x75318: { /* D519F1A8 msr s3_1_c15_c1_5, x8 */
                (void)action(h, 13, UINT64_C(0xd519f1a8), reg(h, 8), 0);
                break;
            }
            case 0x7531c: { /* D51CFEC8 msr s3_4_c15_c14_6, x8 */
                (void)action(h, 13, UINT64_C(0xd51cfec8), reg(h, 8), 0);
                break;
            }
            case 0x75320: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x75324: { /* D5033B9F dsb ish */
                (void)action(h, 11, UINT64_C(0xd5033b9f), UINT64_C(0xd5033b9f), 0);
                break;
            }
            case 0x75328: { /* D5382009 mrs x9, ttbr0_el1 */
                set(h, 9, action(h, 12, UINT64_C(0xd5382009), UINT64_C(0xd5382009), 0));
                break;
            }
            case 0x7532c: { /* D503201F nop  */

                break;
            }
            case 0x75330: { /* 58F34048 ldr x8, #S+5bb38 */
                set(h, 8, read_value(h, (h->base + UINT64_C(0x5bb38)), 8));
                break;
            }
            case 0x75334: { /* 9240BD08 and x8, x8, #0xffffffffffff */
                set(h, 8, (reg(h, 8) & UINT64_C(0xffffffffffff)));
                break;
            }
            case 0x75338: { /* EB08013F cmp x9, x8 */
                compare(h, reg(h, 9), reg(h, 8), 64, 0);
                break;
            }
            case 0x7533c: { /* 54000040 b.eq #S+75344 */
                if (condition(h, EQ)) next = (h->base + UINT64_C(0x75344));
                break;
            }
            case 0x75340: { /* D5182008 msr ttbr0_el1, x8 */
                (void)action(h, 13, UINT64_C(0xd5182008), reg(h, 8), 0);
                break;
            }
            case 0x75344: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x75348: { /* D508871F tlbi vmalle1 */
                (void)action(h, 14, UINT64_C(0xd508871f), UINT64_C(0xd508871f), 0);
                break;
            }
            case 0x7534c: { /* D503363F dsb nshnxs */
                (void)action(h, 11, UINT64_C(0xd503363f), UINT64_C(0xd503363f), 0);
                break;
            }
            case 0x75350: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x75354: { /* D51CD040 msr tpidr_el2, x0 */
                (void)action(h, 13, UINT64_C(0xd51cd040), reg(h, 0), 0);
                break;
            }
            case 0x75358: { /* 10180508 adr x8, #S+a53f8 */
                set(h, 8, (h->base + UINT64_C(0xa53f8)));
                break;
            }
            case 0x7535c: { /* D503201F nop  */

                break;
            }
            case 0x75360: { /* F8BFC108 ldapr x8, [x8] */
                set(h, 8, read_value(h, (reg(h, 8) + UINT64_C(0x0)), 8));
                break;
            }
            case 0x75364: { /* 368800A8 tbz w8, #0x11, #S+75378 */
                if (!((uint32_t)reg(h, 8) & (UINT64_C(0x1) << 17))) next = (h->base + UINT64_C(0x75378));
                break;
            }
            case 0x75368: { /* D503201F nop  */

                break;
            }
            case 0x7536c: { /* 58F325A8 ldr x8, #S+5b820 */
                set(h, 8, read_value(h, (h->base + UINT64_C(0x5b820)), 8));
                break;
            }
            case 0x75370: { /* F9400108 ldr x8, [x8] */
                set(h, 8, read_value(h, (reg(h, 8) + UINT64_C(0x0)), 8));
                break;
            }
            case 0x75374: { /* D518C008 msr vbar_el1, x8 */
                (void)action(h, 13, UINT64_C(0xd518c008), reg(h, 8), 0);
                break;
            }
            case 0x75378: { /* D53EF808 mrs x8, s3_6_c15_c8_0 */
                set(h, 8, action(h, 12, UINT64_C(0xd53ef808), UINT64_C(0xd53ef808), 0));
                break;
            }
            case 0x7537c: { /* B4002008 cbz x8, #S+7577c */
                if (reg(h, 8) == 0) next = (h->base + UINT64_C(0x7577c));
                break;
            }
            case 0x75380: { /* D53EFB28 mrs x8, s3_6_c15_c11_1 */
                set(h, 8, action(h, 12, UINT64_C(0xd53efb28), UINT64_C(0xd53efb28), 0));
                break;
            }
            case 0x75384: { /* 795B9108 ldrh w8, [x8, #0xdc8] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 8) + UINT64_C(0xdc8)), 2)));
                break;
            }
            case 0x75388: { /* 350000E8 cbnz w8, #S+753a4 */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x753a4));
                break;
            }
            case 0x7538c: { /* 39400408 ldrb w8, [x0, #1] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 0) + UINT64_C(0x1)), 1)));
                break;
            }
            case 0x75390: { /* 350000A8 cbnz w8, #S+753a4 */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x753a4));
                break;
            }
            case 0x75394: { /* D53EF808 mrs x8, s3_6_c15_c8_0 */
                set(h, 8, action(h, 12, UINT64_C(0xd53ef808), UINT64_C(0xd53ef808), 0));
                break;
            }
            case 0x75398: { /* B4001FA8 cbz x8, #S+7578c */
                if (reg(h, 8) == 0) next = (h->base + UINT64_C(0x7578c));
                break;
            }
            case 0x7539c: { /* D53EFB3F mrs xzr, s3_6_c15_c11_1 */
                set(h, 32, action(h, 12, UINT64_C(0xd53efb3f), UINT64_C(0xd53efb3f), 0));
                break;
            }
            case 0x753a0: { /* D538001F mrs xzr, midr_el1 */
                set(h, 32, action(h, 12, UINT64_C(0xd538001f), UINT64_C(0xd538001f), 0));
                break;
            }
            case 0x753a4: { /* 39400408 ldrb w8, [x0, #1] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 0) + UINT64_C(0x1)), 1)));
                break;
            }
            case 0x753a8: { /* 35001E08 cbnz w8, #S+75768 */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x75768));
                break;
            }
            case 0x753ac: { /* F0FFFF08 adrp x8, #S+58000 */
                set(h, 8, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x753b0: { /* 39604108 ldrb w8, [x8, #0x810] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 8) + UINT64_C(0x810)), 1)));
                break;
            }
            case 0x753b4: { /* 35001D08 cbnz w8, #S+75754 */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x75754));
                break;
            }
            case 0x753b8: { /* F0FFFF08 adrp x8, #S+58000 */
                set(h, 8, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x753bc: { /* F9440D09 ldr x9, [x8, #0x818] */
                set(h, 9, read_value(h, (reg(h, 8) + UINT64_C(0x818)), 8));
                break;
            }
            case 0x753c0: { /* D100052A sub x10, x9, #1 */
                set(h, 10, (reg(h, 9) - UINT64_C(0x1)));
                break;
            }
            case 0x753c4: { /* B100095F cmn x10, #2 */
                compare(h, reg(h, 10), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x753c8: { /* 54001E62 b.hs #S+75794 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75794));
                break;
            }
            case 0x753cc: { /* F0FFFF0B adrp x11, #S+58000 */
                set(h, 11, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x753d0: { /* F944116A ldr x10, [x11, #0x820] */
                set(h, 10, read_value(h, (reg(h, 11) + UINT64_C(0x820)), 8));
                break;
            }
            case 0x753d4: { /* D100054C sub x12, x10, #1 */
                set(h, 12, (reg(h, 10) - UINT64_C(0x1)));
                break;
            }
            case 0x753d8: { /* B100099F cmn x12, #2 */
                compare(h, reg(h, 12), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x753dc: { /* 54001E42 b.hs #S+757a4 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x757a4));
                break;
            }
            case 0x753e0: { /* EB0A013F cmp x9, x10 */
                compare(h, reg(h, 9), reg(h, 10), 64, 0);
                break;
            }
            case 0x753e4: { /* 54001E88 b.hi #S+757b4 */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x757b4));
                break;
            }
            case 0x753e8: { /* F0FFFF09 adrp x9, #S+58000 */
                set(h, 9, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x753ec: { /* F944152A ldr x10, [x9, #0x828] */
                set(h, 10, read_value(h, (reg(h, 9) + UINT64_C(0x828)), 8));
                break;
            }
            case 0x753f0: { /* D100054C sub x12, x10, #1 */
                set(h, 12, (reg(h, 10) - UINT64_C(0x1)));
                break;
            }
            case 0x753f4: { /* B100099F cmn x12, #2 */
                compare(h, reg(h, 12), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x753f8: { /* 54001E62 b.hs #S+757c4 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x757c4));
                break;
            }
            case 0x753fc: { /* F0FFFF0C adrp x12, #S+58000 */
                set(h, 12, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x75400: { /* F944198D ldr x13, [x12, #0x830] */
                set(h, 13, read_value(h, (reg(h, 12) + UINT64_C(0x830)), 8));
                break;
            }
            case 0x75404: { /* D10005AE sub x14, x13, #1 */
                set(h, 14, (reg(h, 13) - UINT64_C(0x1)));
                break;
            }
            case 0x75408: { /* B10009DF cmn x14, #2 */
                compare(h, reg(h, 14), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x7540c: { /* 54001E42 b.hs #S+757d4 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x757d4));
                break;
            }
            case 0x75410: { /* EB0D015F cmp x10, x13 */
                compare(h, reg(h, 10), reg(h, 13), 64, 0);
                break;
            }
            case 0x75414: { /* 54001E88 b.hi #S+757e4 */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x757e4));
                break;
            }
            case 0x75418: { /* F0FFFF0A adrp x10, #S+58000 */
                set(h, 10, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x7541c: { /* F9441D4D ldr x13, [x10, #0x838] */
                set(h, 13, read_value(h, (reg(h, 10) + UINT64_C(0x838)), 8));
                break;
            }
            case 0x75420: { /* D10005AE sub x14, x13, #1 */
                set(h, 14, (reg(h, 13) - UINT64_C(0x1)));
                break;
            }
            case 0x75424: { /* B10009DF cmn x14, #2 */
                compare(h, reg(h, 14), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x75428: { /* 54001E62 b.hs #S+757f4 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x757f4));
                break;
            }
            case 0x7542c: { /* F0FFFF0E adrp x14, #S+58000 */
                set(h, 14, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x75430: { /* F94421CF ldr x15, [x14, #0x840] */
                set(h, 15, read_value(h, (reg(h, 14) + UINT64_C(0x840)), 8));
                break;
            }
            case 0x75434: { /* D10005F0 sub x16, x15, #1 */
                set(h, 16, (reg(h, 15) - UINT64_C(0x1)));
                break;
            }
            case 0x75438: { /* B1000A1F cmn x16, #2 */
                compare(h, reg(h, 16), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x7543c: { /* 54001E42 b.hs #S+75804 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75804));
                break;
            }
            case 0x75440: { /* EB0F01BF cmp x13, x15 */
                compare(h, reg(h, 13), reg(h, 15), 64, 0);
                break;
            }
            case 0x75444: { /* 54001E88 b.hi #S+75814 */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x75814));
                break;
            }
            case 0x75448: { /* F0FFFF0D adrp x13, #S+58000 */
                set(h, 13, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x7544c: { /* F94425AF ldr x15, [x13, #0x848] */
                set(h, 15, read_value(h, (reg(h, 13) + UINT64_C(0x848)), 8));
                break;
            }
            case 0x75450: { /* D10005F0 sub x16, x15, #1 */
                set(h, 16, (reg(h, 15) - UINT64_C(0x1)));
                break;
            }
            case 0x75454: { /* B1000A1F cmn x16, #2 */
                compare(h, reg(h, 16), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x75458: { /* 54001E62 b.hs #S+75824 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75824));
                break;
            }
            case 0x7545c: { /* F0FFFF10 adrp x16, #S+58000 */
                set(h, 16, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x75460: { /* F9442A11 ldr x17, [x16, #0x850] */
                set(h, 17, read_value(h, (reg(h, 16) + UINT64_C(0x850)), 8));
                break;
            }
            case 0x75464: { /* D1000620 sub x0, x17, #1 */
                set(h, 0, (reg(h, 17) - UINT64_C(0x1)));
                break;
            }
            case 0x75468: { /* B100081F cmn x0, #2 */
                compare(h, reg(h, 0), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x7546c: { /* 54001E42 b.hs #S+75834 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75834));
                break;
            }
            case 0x75470: { /* EB1101FF cmp x15, x17 */
                compare(h, reg(h, 15), reg(h, 17), 64, 0);
                break;
            }
            case 0x75474: { /* 54001E88 b.hi #S+75844 */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x75844));
                break;
            }
            case 0x75478: { /* F0FFFF0F adrp x15, #S+58000 */
                set(h, 15, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x7547c: { /* F9442DF1 ldr x17, [x15, #0x858] */
                set(h, 17, read_value(h, (reg(h, 15) + UINT64_C(0x858)), 8));
                break;
            }
            case 0x75480: { /* D1000620 sub x0, x17, #1 */
                set(h, 0, (reg(h, 17) - UINT64_C(0x1)));
                break;
            }
            case 0x75484: { /* B100081F cmn x0, #2 */
                compare(h, reg(h, 0), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x75488: { /* 54001E62 b.hs #S+75854 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75854));
                break;
            }
            case 0x7548c: { /* F0FFFF00 adrp x0, #S+58000 */
                set(h, 0, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x75490: { /* F9443001 ldr x1, [x0, #0x860] */
                set(h, 1, read_value(h, (reg(h, 0) + UINT64_C(0x860)), 8));
                break;
            }
            case 0x75494: { /* D1000422 sub x2, x1, #1 */
                set(h, 2, (reg(h, 1) - UINT64_C(0x1)));
                break;
            }
            case 0x75498: { /* B100085F cmn x2, #2 */
                compare(h, reg(h, 2), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x7549c: { /* 54001E42 b.hs #S+75864 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75864));
                break;
            }
            case 0x754a0: { /* EB01023F cmp x17, x1 */
                compare(h, reg(h, 17), reg(h, 1), 64, 0);
                break;
            }
            case 0x754a4: { /* 54001E88 b.hi #S+75874 */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x75874));
                break;
            }
            case 0x754a8: { /* F0FFFF11 adrp x17, #S+58000 */
                set(h, 17, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x754ac: { /* F9443622 ldr x2, [x17, #0x868] */
                set(h, 2, read_value(h, (reg(h, 17) + UINT64_C(0x868)), 8));
                break;
            }
            case 0x754b0: { /* D1000441 sub x1, x2, #1 */
                set(h, 1, (reg(h, 2) - UINT64_C(0x1)));
                break;
            }
            case 0x754b4: { /* B100083F cmn x1, #2 */
                compare(h, reg(h, 1), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x754b8: { /* 54001E62 b.hs #S+75884 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x75884));
                break;
            }
            case 0x754bc: { /* F0FFFF01 adrp x1, #S+58000 */
                set(h, 1, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe3000)));
                break;
            }
            case 0x754c0: { /* F9443823 ldr x3, [x1, #0x870] */
                set(h, 3, read_value(h, (reg(h, 1) + UINT64_C(0x870)), 8));
                break;
            }
            case 0x754c4: { /* D1000464 sub x4, x3, #1 */
                set(h, 4, (reg(h, 3) - UINT64_C(0x1)));
                break;
            }
            case 0x754c8: { /* B100089F cmn x4, #2 */
                compare(h, reg(h, 4), UINT64_C(0x2), 64, 1);
                break;
            }
            case 0x754cc: { /* 54001EA2 b.hs #S+758a0 */
                if (condition(h, HS)) next = (h->base + UINT64_C(0x758a0));
                break;
            }
            case 0x754d0: { /* EB03005F cmp x2, x3 */
                compare(h, reg(h, 2), reg(h, 3), 64, 0);
                break;
            }
            case 0x754d4: { /* 54001F48 b.hi #S+758bc */
                if (condition(h, HI)) next = (h->base + UINT64_C(0x758bc));
                break;
            }
            case 0x754d8: { /* D53EF802 mrs x2, s3_6_c15_c8_0 */
                set(h, 2, action(h, 12, UINT64_C(0xd53ef802), UINT64_C(0xd53ef802), 0));
                break;
            }
            case 0x754dc: { /* B4001FE2 cbz x2, #S+758d8 */
                if (reg(h, 2) == 0) next = (h->base + UINT64_C(0x758d8));
                break;
            }
            case 0x754e0: { /* D53EFB24 mrs x4, s3_6_c15_c11_1 */
                set(h, 4, action(h, 12, UINT64_C(0xd53efb24), UINT64_C(0xd53efb24), 0));
                break;
            }
            case 0x754e4: { /* D2803342 mov x2, #0x19a */
                set(h, 2, UINT64_C(0x19a));
                break;
            }
            case 0x754e8: { /* F2A01542 movk x2, #0xaa, lsl #16 */
                movk(h, 2, UINT64_C(0xaa), 16);
                break;
            }
            case 0x754ec: { /* F2F80002 movk x2, #0xc000, lsl #48 */
                movk(h, 2, UINT64_C(0xc000), 48);
                break;
            }
            case 0x754f0: { /* D2805543 mov x3, #0x2aa */
                set(h, 3, UINT64_C(0x2aa));
                break;
            }
            case 0x754f4: { /* F2A01343 movk x3, #0x9a, lsl #16 */
                movk(h, 3, UINT64_C(0x9a), 16);
                break;
            }
            case 0x754f8: { /* F2F80003 movk x3, #0xc000, lsl #48 */
                movk(h, 3, UINT64_C(0xc000), 48);
                break;
            }
            case 0x754fc: { /* 795B9085 ldrh w5, [x4, #0xdc8] */
                set(h, 5, (uint32_t)(read_value(h, (reg(h, 4) + UINT64_C(0xdc8)), 2)));
                break;
            }
            case 0x75500: { /* 90000184 adrp x4, #S+a5000 */
                set(h, 4, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0x30000)));
                break;
            }
            case 0x75504: { /* 34000985 cbz w5, #S+75634 */
                if ((uint32_t)reg(h, 5) == 0) next = (h->base + UINT64_C(0x75634));
                break;
            }
            case 0x75508: { /* D538B187 mrs x7, s3_0_c11_c1_4 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b187), UINT64_C(0xd538b187), 0));
                break;
            }
            case 0x7550c: { /* D538B005 mrs x5, s3_0_c11_c0_0 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b005), UINT64_C(0xd538b005), 0));
                break;
            }
            case 0x75510: { /* D538B026 mrs x6, s3_0_c11_c0_1 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b026), UINT64_C(0xd538b026), 0));
                break;
            }
            case 0x75514: { /* B24107F3 mov x19, #-0x7fffffffffffffff */
                set(h, 19, UINT64_C(0x8000000000000001));
                break;
            }
            case 0x75518: { /* EB1300FF cmp x7, x19 */
                compare(h, reg(h, 7), reg(h, 19), 64, 0);
                break;
            }
            case 0x7551c: { /* 54002361 b.ne #S+75988 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75988));
                break;
            }
            case 0x75520: { /* F9440D07 ldr x7, [x8, #0x818] */
                set(h, 7, read_value(h, (reg(h, 8) + UINT64_C(0x818)), 8));
                break;
            }
            case 0x75524: { /* F9441173 ldr x19, [x11, #0x820] */
                set(h, 19, read_value(h, (reg(h, 11) + UINT64_C(0x820)), 8));
                break;
            }
            case 0x75528: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x7552c: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x75530: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75534: { /* 54002301 b.ne #S+75994 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75994));
                break;
            }
            case 0x75538: { /* 3946C085 ldrb w5, [x4, #0x1b0] */
                set(h, 5, (uint32_t)(read_value(h, (reg(h, 4) + UINT64_C(0x1b0)), 1)));
                break;
            }
            case 0x7553c: { /* 350001A5 cbnz w5, #S+75570 */
                if ((uint32_t)reg(h, 5) != 0) next = (h->base + UINT64_C(0x75570));
                break;
            }
            case 0x75540: { /* D538B1A7 mrs x7, s3_0_c11_c1_5 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b1a7), UINT64_C(0xd538b1a7), 0));
                break;
            }
            case 0x75544: { /* D538B045 mrs x5, s3_0_c11_c0_2 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b045), UINT64_C(0xd538b045), 0));
                break;
            }
            case 0x75548: { /* D538B066 mrs x6, s3_0_c11_c0_3 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b066), UINT64_C(0xd538b066), 0));
                break;
            }
            case 0x7554c: { /* B24107F3 mov x19, #-0x7fffffffffffffff */
                set(h, 19, UINT64_C(0x8000000000000001));
                break;
            }
            case 0x75550: { /* EB1300FF cmp x7, x19 */
                compare(h, reg(h, 7), reg(h, 19), 64, 0);
                break;
            }
            case 0x75554: { /* 54002641 b.ne #S+75a1c */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a1c));
                break;
            }
            case 0x75558: { /* F9441527 ldr x7, [x9, #0x828] */
                set(h, 7, read_value(h, (reg(h, 9) + UINT64_C(0x828)), 8));
                break;
            }
            case 0x7555c: { /* F9441993 ldr x19, [x12, #0x830] */
                set(h, 19, read_value(h, (reg(h, 12) + UINT64_C(0x830)), 8));
                break;
            }
            case 0x75560: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75564: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x75568: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x7556c: { /* 54002681 b.ne #S+75a3c */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a3c));
                break;
            }
            case 0x75570: { /* D538B547 mrs x7, s3_0_c11_c5_2 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b547), UINT64_C(0xd538b547), 0));
                break;
            }
            case 0x75574: { /* D538B245 mrs x5, s3_0_c11_c2_2 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b245), UINT64_C(0xd538b245), 0));
                break;
            }
            case 0x75578: { /* D538B266 mrs x6, s3_0_c11_c2_3 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b266), UINT64_C(0xd538b266), 0));
                break;
            }
            case 0x7557c: { /* EB0200FF cmp x7, x2 */
                compare(h, reg(h, 7), reg(h, 2), 64, 0);
                break;
            }
            case 0x75580: { /* 54002121 b.ne #S+759a4 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759a4));
                break;
            }
            case 0x75584: { /* F9441D47 ldr x7, [x10, #0x838] */
                set(h, 7, read_value(h, (reg(h, 10) + UINT64_C(0x838)), 8));
                break;
            }
            case 0x75588: { /* F94421D3 ldr x19, [x14, #0x840] */
                set(h, 19, read_value(h, (reg(h, 14) + UINT64_C(0x840)), 8));
                break;
            }
            case 0x7558c: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75590: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x75594: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75598: { /* 540020E1 b.ne #S+759b4 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759b4));
                break;
            }
            case 0x7559c: { /* D538B567 mrs x7, s3_0_c11_c5_3 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b567), UINT64_C(0xd538b567), 0));
                break;
            }
            case 0x755a0: { /* D538B285 mrs x5, s3_0_c11_c2_4 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b285), UINT64_C(0xd538b285), 0));
                break;
            }
            case 0x755a4: { /* D538B2A6 mrs x6, s3_0_c11_c2_5 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b2a6), UINT64_C(0xd538b2a6), 0));
                break;
            }
            case 0x755a8: { /* EB0300FF cmp x7, x3 */
                compare(h, reg(h, 7), reg(h, 3), 64, 0);
                break;
            }
            case 0x755ac: { /* 540020C1 b.ne #S+759c4 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759c4));
                break;
            }
            case 0x755b0: { /* F94425A7 ldr x7, [x13, #0x848] */
                set(h, 7, read_value(h, (reg(h, 13) + UINT64_C(0x848)), 8));
                break;
            }
            case 0x755b4: { /* F9442A13 ldr x19, [x16, #0x850] */
                set(h, 19, read_value(h, (reg(h, 16) + UINT64_C(0x850)), 8));
                break;
            }
            case 0x755b8: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x755bc: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x755c0: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x755c4: { /* 54002081 b.ne #S+759d4 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759d4));
                break;
            }
            case 0x755c8: { /* D538B587 mrs x7, s3_0_c11_c5_4 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b587), UINT64_C(0xd538b587), 0));
                break;
            }
            case 0x755cc: { /* D538B2C5 mrs x5, s3_0_c11_c2_6 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b2c5), UINT64_C(0xd538b2c5), 0));
                break;
            }
            case 0x755d0: { /* D538B2E6 mrs x6, s3_0_c11_c2_7 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b2e6), UINT64_C(0xd538b2e6), 0));
                break;
            }
            case 0x755d4: { /* 91034053 add x19, x2, #0xd0 */
                set(h, 19, (reg(h, 2) + UINT64_C(0xd0)));
                break;
            }
            case 0x755d8: { /* EB1300FF cmp x7, x19 */
                compare(h, reg(h, 7), reg(h, 19), 64, 0);
                break;
            }
            case 0x755dc: { /* 54002041 b.ne #S+759e4 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759e4));
                break;
            }
            case 0x755e0: { /* F9442DE7 ldr x7, [x15, #0x858] */
                set(h, 7, read_value(h, (reg(h, 15) + UINT64_C(0x858)), 8));
                break;
            }
            case 0x755e4: { /* F9443013 ldr x19, [x0, #0x860] */
                set(h, 19, read_value(h, (reg(h, 0) + UINT64_C(0x860)), 8));
                break;
            }
            case 0x755e8: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x755ec: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x755f0: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x755f4: { /* 54001FE1 b.ne #S+759f0 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x759f0));
                break;
            }
            case 0x755f8: { /* D538B5A7 mrs x7, s3_0_c11_c5_5 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b5a7), UINT64_C(0xd538b5a7), 0));
                break;
            }
            case 0x755fc: { /* D538B305 mrs x5, s3_0_c11_c3_0 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b305), UINT64_C(0xd538b305), 0));
                break;
            }
            case 0x75600: { /* D538B326 mrs x6, s3_0_c11_c3_1 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b326), UINT64_C(0xd538b326), 0));
                break;
            }
            case 0x75604: { /* 91043C53 add x19, x2, #0x10f */
                set(h, 19, (reg(h, 2) + UINT64_C(0x10f)));
                break;
            }
            case 0x75608: { /* EB1300FF cmp x7, x19 */
                compare(h, reg(h, 7), reg(h, 19), 64, 0);
                break;
            }
            case 0x7560c: { /* 54001FA1 b.ne #S+75a00 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a00));
                break;
            }
            case 0x75610: { /* F9443627 ldr x7, [x17, #0x868] */
                set(h, 7, read_value(h, (reg(h, 17) + UINT64_C(0x868)), 8));
                break;
            }
            case 0x75614: { /* F9443833 ldr x19, [x1, #0x870] */
                set(h, 19, read_value(h, (reg(h, 1) + UINT64_C(0x870)), 8));
                break;
            }
            case 0x75618: { /* 9274CE74 and x20, x19, #0xfffffffffffff000 */
                set(h, 20, (reg(h, 19) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x7561c: { /* EB0500FF cmp x7, x5 */
                compare(h, reg(h, 7), reg(h, 5), 64, 0);
                break;
            }
            case 0x75620: { /* FA460280 ccmp x20, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 20), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75624: { /* 54001F41 b.ne #S+75a0c */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a0c));
                break;
            }
            case 0x75628: { /* D5384245 mrs x5, currentel */
                set(h, 5, action(h, 12, UINT64_C(0xd5384245), UINT64_C(0xd5384245), 0));
                break;
            }
            case 0x7562c: { /* F10020BF cmp x5, #8 */
                compare(h, reg(h, 5), UINT64_C(0x8), 64, 0);
                break;
            }
            case 0x75630: { /* 54000921 b.ne #S+75754 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75754));
                break;
            }
            case 0x75634: { /* D538B847 mrs x7, s3_0_c11_c8_2 */
                set(h, 7, action(h, 12, UINT64_C(0xd538b847), UINT64_C(0xd538b847), 0));
                break;
            }
            case 0x75638: { /* D538B6C5 mrs x5, s3_0_c11_c6_6 */
                set(h, 5, action(h, 12, UINT64_C(0xd538b6c5), UINT64_C(0xd538b6c5), 0));
                break;
            }
            case 0x7563c: { /* D538B6E6 mrs x6, s3_0_c11_c6_7 */
                set(h, 6, action(h, 12, UINT64_C(0xd538b6e6), UINT64_C(0xd538b6e6), 0));
                break;
            }
            case 0x75640: { /* B24107F3 mov x19, #-0x7fffffffffffffff */
                set(h, 19, UINT64_C(0x8000000000000001));
                break;
            }
            case 0x75644: { /* EB1300FF cmp x7, x19 */
                compare(h, reg(h, 7), reg(h, 19), 64, 0);
                break;
            }
            case 0x75648: { /* 540014C1 b.ne #S+758e0 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x758e0));
                break;
            }
            case 0x7564c: { /* F9440D08 ldr x8, [x8, #0x818] */
                set(h, 8, read_value(h, (reg(h, 8) + UINT64_C(0x818)), 8));
                break;
            }
            case 0x75650: { /* F944116B ldr x11, [x11, #0x820] */
                set(h, 11, read_value(h, (reg(h, 11) + UINT64_C(0x820)), 8));
                break;
            }
            case 0x75654: { /* 9274CD67 and x7, x11, #0xfffffffffffff000 */
                set(h, 7, (reg(h, 11) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75658: { /* EB05011F cmp x8, x5 */
                compare(h, reg(h, 8), reg(h, 5), 64, 0);
                break;
            }
            case 0x7565c: { /* FA4600E0 ccmp x7, x6, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 7), reg(h, 6), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75660: { /* 54001461 b.ne #S+758ec */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x758ec));
                break;
            }
            case 0x75664: { /* 3946C088 ldrb w8, [x4, #0x1b0] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 4) + UINT64_C(0x1b0)), 1)));
                break;
            }
            case 0x75668: { /* 350001A8 cbnz w8, #S+7569c */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x7569c));
                break;
            }
            case 0x7566c: { /* D538B864 mrs x4, s3_0_c11_c8_3 */
                set(h, 4, action(h, 12, UINT64_C(0xd538b864), UINT64_C(0xd538b864), 0));
                break;
            }
            case 0x75670: { /* D538B708 mrs x8, s3_0_c11_c7_0 */
                set(h, 8, action(h, 12, UINT64_C(0xd538b708), UINT64_C(0xd538b708), 0));
                break;
            }
            case 0x75674: { /* D538B72B mrs x11, s3_0_c11_c7_1 */
                set(h, 11, action(h, 12, UINT64_C(0xd538b72b), UINT64_C(0xd538b72b), 0));
                break;
            }
            case 0x75678: { /* B24107E5 mov x5, #-0x7fffffffffffffff */
                set(h, 5, UINT64_C(0x8000000000000001));
                break;
            }
            case 0x7567c: { /* EB05009F cmp x4, x5 */
                compare(h, reg(h, 4), reg(h, 5), 64, 0);
                break;
            }
            case 0x75680: { /* 54001EE1 b.ne #S+75a5c */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a5c));
                break;
            }
            case 0x75684: { /* F9441529 ldr x9, [x9, #0x828] */
                set(h, 9, read_value(h, (reg(h, 9) + UINT64_C(0x828)), 8));
                break;
            }
            case 0x75688: { /* F944198C ldr x12, [x12, #0x830] */
                set(h, 12, read_value(h, (reg(h, 12) + UINT64_C(0x830)), 8));
                break;
            }
            case 0x7568c: { /* 9274CD84 and x4, x12, #0xfffffffffffff000 */
                set(h, 4, (reg(h, 12) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75690: { /* EB08013F cmp x9, x8 */
                compare(h, reg(h, 9), reg(h, 8), 64, 0);
                break;
            }
            case 0x75694: { /* FA4B0080 ccmp x4, x11, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 4), reg(h, 11), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75698: { /* 54001EA1 b.ne #S+75a6c */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75a6c));
                break;
            }
            case 0x7569c: { /* D538B88B mrs x11, s3_0_c11_c8_4 */
                set(h, 11, action(h, 12, UINT64_C(0xd538b88b), UINT64_C(0xd538b88b), 0));
                break;
            }
            case 0x756a0: { /* D538B748 mrs x8, s3_0_c11_c7_2 */
                set(h, 8, action(h, 12, UINT64_C(0xd538b748), UINT64_C(0xd538b748), 0));
                break;
            }
            case 0x756a4: { /* D538B769 mrs x9, s3_0_c11_c7_3 */
                set(h, 9, action(h, 12, UINT64_C(0xd538b769), UINT64_C(0xd538b769), 0));
                break;
            }
            case 0x756a8: { /* EB02017F cmp x11, x2 */
                compare(h, reg(h, 11), reg(h, 2), 64, 0);
                break;
            }
            case 0x756ac: { /* 540012C1 b.ne #S+75904 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75904));
                break;
            }
            case 0x756b0: { /* F9441D4A ldr x10, [x10, #0x838] */
                set(h, 10, read_value(h, (reg(h, 10) + UINT64_C(0x838)), 8));
                break;
            }
            case 0x756b4: { /* F94421CB ldr x11, [x14, #0x840] */
                set(h, 11, read_value(h, (reg(h, 14) + UINT64_C(0x840)), 8));
                break;
            }
            case 0x756b8: { /* 9274CD6C and x12, x11, #0xfffffffffffff000 */
                set(h, 12, (reg(h, 11) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x756bc: { /* EB08015F cmp x10, x8 */
                compare(h, reg(h, 10), reg(h, 8), 64, 0);
                break;
            }
            case 0x756c0: { /* FA490180 ccmp x12, x9, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 12), reg(h, 9), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x756c4: { /* 54001281 b.ne #S+75914 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75914));
                break;
            }
            case 0x756c8: { /* D538B8AA mrs x10, s3_0_c11_c8_5 */
                set(h, 10, action(h, 12, UINT64_C(0xd538b8aa), UINT64_C(0xd538b8aa), 0));
                break;
            }
            case 0x756cc: { /* D538B788 mrs x8, s3_0_c11_c7_4 */
                set(h, 8, action(h, 12, UINT64_C(0xd538b788), UINT64_C(0xd538b788), 0));
                break;
            }
            case 0x756d0: { /* D538B7A9 mrs x9, s3_0_c11_c7_5 */
                set(h, 9, action(h, 12, UINT64_C(0xd538b7a9), UINT64_C(0xd538b7a9), 0));
                break;
            }
            case 0x756d4: { /* EB03015F cmp x10, x3 */
                compare(h, reg(h, 10), reg(h, 3), 64, 0);
                break;
            }
            case 0x756d8: { /* 54001261 b.ne #S+75924 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75924));
                break;
            }
            case 0x756dc: { /* F94425AA ldr x10, [x13, #0x848] */
                set(h, 10, read_value(h, (reg(h, 13) + UINT64_C(0x848)), 8));
                break;
            }
            case 0x756e0: { /* F9442A0B ldr x11, [x16, #0x850] */
                set(h, 11, read_value(h, (reg(h, 16) + UINT64_C(0x850)), 8));
                break;
            }
            case 0x756e4: { /* 9274CD6C and x12, x11, #0xfffffffffffff000 */
                set(h, 12, (reg(h, 11) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x756e8: { /* EB08015F cmp x10, x8 */
                compare(h, reg(h, 10), reg(h, 8), 64, 0);
                break;
            }
            case 0x756ec: { /* FA490180 ccmp x12, x9, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 12), reg(h, 9), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x756f0: { /* 54001221 b.ne #S+75934 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75934));
                break;
            }
            case 0x756f4: { /* D538B8CA mrs x10, s3_0_c11_c8_6 */
                set(h, 10, action(h, 12, UINT64_C(0xd538b8ca), UINT64_C(0xd538b8ca), 0));
                break;
            }
            case 0x756f8: { /* D538B7C8 mrs x8, s3_0_c11_c7_6 */
                set(h, 8, action(h, 12, UINT64_C(0xd538b7c8), UINT64_C(0xd538b7c8), 0));
                break;
            }
            case 0x756fc: { /* D538B7E9 mrs x9, s3_0_c11_c7_7 */
                set(h, 9, action(h, 12, UINT64_C(0xd538b7e9), UINT64_C(0xd538b7e9), 0));
                break;
            }
            case 0x75700: { /* 9103404B add x11, x2, #0xd0 */
                set(h, 11, (reg(h, 2) + UINT64_C(0xd0)));
                break;
            }
            case 0x75704: { /* EB0B015F cmp x10, x11 */
                compare(h, reg(h, 10), reg(h, 11), 64, 0);
                break;
            }
            case 0x75708: { /* 540011E1 b.ne #S+75944 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75944));
                break;
            }
            case 0x7570c: { /* F9442DEA ldr x10, [x15, #0x858] */
                set(h, 10, read_value(h, (reg(h, 15) + UINT64_C(0x858)), 8));
                break;
            }
            case 0x75710: { /* F944300B ldr x11, [x0, #0x860] */
                set(h, 11, read_value(h, (reg(h, 0) + UINT64_C(0x860)), 8));
                break;
            }
            case 0x75714: { /* 9274CD6C and x12, x11, #0xfffffffffffff000 */
                set(h, 12, (reg(h, 11) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75718: { /* EB08015F cmp x10, x8 */
                compare(h, reg(h, 10), reg(h, 8), 64, 0);
                break;
            }
            case 0x7571c: { /* FA490180 ccmp x12, x9, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 12), reg(h, 9), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75720: { /* 54001181 b.ne #S+75950 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75950));
                break;
            }
            case 0x75724: { /* D538B8EA mrs x10, s3_0_c11_c8_7 */
                set(h, 10, action(h, 12, UINT64_C(0xd538b8ea), UINT64_C(0xd538b8ea), 0));
                break;
            }
            case 0x75728: { /* D538B808 mrs x8, s3_0_c11_c8_0 */
                set(h, 8, action(h, 12, UINT64_C(0xd538b808), UINT64_C(0xd538b808), 0));
                break;
            }
            case 0x7572c: { /* D538B829 mrs x9, s3_0_c11_c8_1 */
                set(h, 9, action(h, 12, UINT64_C(0xd538b829), UINT64_C(0xd538b829), 0));
                break;
            }
            case 0x75730: { /* 91043C4B add x11, x2, #0x10f */
                set(h, 11, (reg(h, 2) + UINT64_C(0x10f)));
                break;
            }
            case 0x75734: { /* EB0B015F cmp x10, x11 */
                compare(h, reg(h, 10), reg(h, 11), 64, 0);
                break;
            }
            case 0x75738: { /* 54001141 b.ne #S+75960 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75960));
                break;
            }
            case 0x7573c: { /* F944362A ldr x10, [x17, #0x868] */
                set(h, 10, read_value(h, (reg(h, 17) + UINT64_C(0x868)), 8));
                break;
            }
            case 0x75740: { /* F944382B ldr x11, [x1, #0x870] */
                set(h, 11, read_value(h, (reg(h, 1) + UINT64_C(0x870)), 8));
                break;
            }
            case 0x75744: { /* 9274CD6C and x12, x11, #0xfffffffffffff000 */
                set(h, 12, (reg(h, 11) & UINT64_C(0xfffffffffffff000)));
                break;
            }
            case 0x75748: { /* EB08015F cmp x10, x8 */
                compare(h, reg(h, 10), reg(h, 8), 64, 0);
                break;
            }
            case 0x7574c: { /* FA490180 ccmp x12, x9, #0, eq */
                if (condition(h, EQ)) compare(h, reg(h, 12), reg(h, 9), 64, 0); else { h->state.nzcv = UINT64_C(0x0); h->state.nzcv_known = 1; }
                break;
            }
            case 0x75750: { /* 54001101 b.ne #S+75970 */
                if (condition(h, NE)) next = (h->base + UINT64_C(0x75970));
                break;
            }
            case 0x75754: { /* B278A7E8 mov x8, #0x3ffffffffff00 */
                set(h, 8, UINT64_C(0x3ffffffffff00));
                break;
            }
            case 0x75758: { /* F2A01FE8 movk x8, #0xff, lsl #16 */
                movk(h, 8, UINT64_C(0xff), 16);
                break;
            }
            case 0x7575c: { /* F2C06008 movk x8, #0x300, lsl #32 */
                movk(h, 8, UINT64_C(0x300), 32);
                break;
            }
            case 0x75760: { /* D51EF8A8 msr s3_6_c15_c8_5, x8 */
                (void)action(h, 13, UINT64_C(0xd51ef8a8), reg(h, 8), 0);
                break;
            }
            case 0x75764: { /* D519F848 msr s3_1_c15_c8_2, x8 */
                (void)action(h, 13, UINT64_C(0xd519f848), reg(h, 8), 0);
                break;
            }
            case 0x75768: { /* A9447BFD ldp x29, x30, [sp, #0x40] */
                load_pair(h, (reg(h, 31) + UINT64_C(0x40)), 29, 30);
                break;
            }
            case 0x7576c: { /* A9434FF4 ldp x20, x19, [sp, #0x30] */
                load_pair(h, (reg(h, 31) + UINT64_C(0x30)), 20, 19);
                break;
            }
            case 0x75770: { /* 910143FF add sp, sp, #0x50 */
                set(h, 31, (reg(h, 31) + UINT64_C(0x50)));
                break;
            }
            case 0x75774: { /* D50323FF autibsp  */
                set(h, 30, action(h, 18, UINT64_C(0xd50323ff), reg(h, 30), reg(h, 31)));
                break;
            }
            case 0x75778: { /* 17FFD84E b #S+6b8b0 */
                next = (h->base + UINT64_C(0x6b8b0));
                break;
            }
            case 0x7577c: { /* D53CD048 mrs x8, tpidr_el2 */
                set(h, 8, action(h, 12, UINT64_C(0xd53cd048), UINT64_C(0xd53cd048), 0));
                break;
            }
            case 0x75780: { /* 795B9108 ldrh w8, [x8, #0xdc8] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 8) + UINT64_C(0xdc8)), 2)));
                break;
            }
            case 0x75784: { /* 35FFE108 cbnz w8, #S+753a4 */
                if ((uint32_t)reg(h, 8) != 0) next = (h->base + UINT64_C(0x753a4));
                break;
            }
            case 0x75788: { /* 17FFFF01 b #S+7538c */
                next = (h->base + UINT64_C(0x7538c));
                break;
            }
            case 0x7578c: { /* D53CD05F mrs xzr, tpidr_el2 */
                set(h, 32, action(h, 12, UINT64_C(0xd53cd05f), UINT64_C(0xd53cd05f), 0));
                break;
            }
            case 0x75790: { /* 17FFFF04 b #S+753a0 */
                next = (h->base + UINT64_C(0x753a0));
                break;
            }
            case 0x75794: { /* 70C93568 adr x8, #S+07e43 */
                set(h, 8, (h->base + UINT64_C(0x7e43)));
                break;
            }
            case 0x75798: { /* D503201F nop  */

                break;
            }
            case 0x7579c: { /* F90007E9 str x9, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 9));
                break;
            }
            case 0x757a0: { /* 1400003C b #S+75890 */
                next = (h->base + UINT64_C(0x75890));
                break;
            }
            case 0x757a4: { /* 70C934E8 adr x8, #S+07e43 */
                set(h, 8, (h->base + UINT64_C(0x7e43)));
                break;
            }
            case 0x757a8: { /* D503201F nop  */

                break;
            }
            case 0x757ac: { /* F90007EA str x10, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 10));
                break;
            }
            case 0x757b0: { /* 1400003F b #S+758ac */
                next = (h->base + UINT64_C(0x758ac));
                break;
            }
            case 0x757b4: { /* 70C93468 adr x8, #S+07e43 */
                set(h, 8, (h->base + UINT64_C(0x7e43)));
                break;
            }
            case 0x757b8: { /* D503201F nop  */

                break;
            }
            case 0x757bc: { /* A900ABE9 stp x9, x10, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 9, 10);
                break;
            }
            case 0x757c0: { /* 14000042 b #S+758c8 */
                next = (h->base + UINT64_C(0x758c8));
                break;
            }
            case 0x757c4: { /* 50C93428 adr x8, #S+07e4a */
                set(h, 8, (h->base + UINT64_C(0x7e4a)));
                break;
            }
            case 0x757c8: { /* D503201F nop  */

                break;
            }
            case 0x757cc: { /* F90007EA str x10, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 10));
                break;
            }
            case 0x757d0: { /* 14000030 b #S+75890 */
                next = (h->base + UINT64_C(0x75890));
                break;
            }
            case 0x757d4: { /* 50C933A8 adr x8, #S+07e4a */
                set(h, 8, (h->base + UINT64_C(0x7e4a)));
                break;
            }
            case 0x757d8: { /* D503201F nop  */

                break;
            }
            case 0x757dc: { /* F90007ED str x13, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 13));
                break;
            }
            case 0x757e0: { /* 14000033 b #S+758ac */
                next = (h->base + UINT64_C(0x758ac));
                break;
            }
            case 0x757e4: { /* 50C93328 adr x8, #S+07e4a */
                set(h, 8, (h->base + UINT64_C(0x7e4a)));
                break;
            }
            case 0x757e8: { /* D503201F nop  */

                break;
            }
            case 0x757ec: { /* A900B7EA stp x10, x13, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 10, 13);
                break;
            }
            case 0x757f0: { /* 14000036 b #S+758c8 */
                next = (h->base + UINT64_C(0x758c8));
                break;
            }
            case 0x757f4: { /* 10C8BDA8 adr x8, #S+06fa8 */
                set(h, 8, (h->base + UINT64_C(0x6fa8)));
                break;
            }
            case 0x757f8: { /* D503201F nop  */

                break;
            }
            case 0x757fc: { /* F90007ED str x13, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 13));
                break;
            }
            case 0x75800: { /* 14000024 b #S+75890 */
                next = (h->base + UINT64_C(0x75890));
                break;
            }
            case 0x75804: { /* 10C8BD28 adr x8, #S+06fa8 */
                set(h, 8, (h->base + UINT64_C(0x6fa8)));
                break;
            }
            case 0x75808: { /* D503201F nop  */

                break;
            }
            case 0x7580c: { /* F90007EF str x15, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 15));
                break;
            }
            case 0x75810: { /* 14000027 b #S+758ac */
                next = (h->base + UINT64_C(0x758ac));
                break;
            }
            case 0x75814: { /* 10C8BCA8 adr x8, #S+06fa8 */
                set(h, 8, (h->base + UINT64_C(0x6fa8)));
                break;
            }
            case 0x75818: { /* D503201F nop  */

                break;
            }
            case 0x7581c: { /* A900BFED stp x13, x15, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 13, 15);
                break;
            }
            case 0x75820: { /* 1400002A b #S+758c8 */
                next = (h->base + UINT64_C(0x758c8));
                break;
            }
            case 0x75824: { /* 70C8BC48 adr x8, #S+06faf */
                set(h, 8, (h->base + UINT64_C(0x6faf)));
                break;
            }
            case 0x75828: { /* D503201F nop  */

                break;
            }
            case 0x7582c: { /* F90007EF str x15, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 15));
                break;
            }
            case 0x75830: { /* 14000018 b #S+75890 */
                next = (h->base + UINT64_C(0x75890));
                break;
            }
            case 0x75834: { /* 70C8BBC8 adr x8, #S+06faf */
                set(h, 8, (h->base + UINT64_C(0x6faf)));
                break;
            }
            case 0x75838: { /* D503201F nop  */

                break;
            }
            case 0x7583c: { /* F90007F1 str x17, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 17));
                break;
            }
            case 0x75840: { /* 1400001B b #S+758ac */
                next = (h->base + UINT64_C(0x758ac));
                break;
            }
            case 0x75844: { /* 70C8BB48 adr x8, #S+06faf */
                set(h, 8, (h->base + UINT64_C(0x6faf)));
                break;
            }
            case 0x75848: { /* D503201F nop  */

                break;
            }
            case 0x7584c: { /* A900C7EF stp x15, x17, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 15, 17);
                break;
            }
            case 0x75850: { /* 1400001E b #S+758c8 */
                next = (h->base + UINT64_C(0x758c8));
                break;
            }
            case 0x75854: { /* 50C8BB08 adr x8, #S+06fb6 */
                set(h, 8, (h->base + UINT64_C(0x6fb6)));
                break;
            }
            case 0x75858: { /* D503201F nop  */

                break;
            }
            case 0x7585c: { /* F90007F1 str x17, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 17));
                break;
            }
            case 0x75860: { /* 1400000C b #S+75890 */
                next = (h->base + UINT64_C(0x75890));
                break;
            }
            case 0x75864: { /* 50C8BA88 adr x8, #S+06fb6 */
                set(h, 8, (h->base + UINT64_C(0x6fb6)));
                break;
            }
            case 0x75868: { /* D503201F nop  */

                break;
            }
            case 0x7586c: { /* F90007E1 str x1, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 1));
                break;
            }
            case 0x75870: { /* 1400000F b #S+758ac */
                next = (h->base + UINT64_C(0x758ac));
                break;
            }
            case 0x75874: { /* 50C8BA08 adr x8, #S+06fb6 */
                set(h, 8, (h->base + UINT64_C(0x6fb6)));
                break;
            }
            case 0x75878: { /* D503201F nop  */

                break;
            }
            case 0x7587c: { /* A90087F1 stp x17, x1, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 17, 1);
                break;
            }
            case 0x75880: { /* 14000012 b #S+758c8 */
                next = (h->base + UINT64_C(0x758c8));
                break;
            }
            case 0x75884: { /* 30C8B9C8 adr x8, #S+06fbd */
                set(h, 8, (h->base + UINT64_C(0x6fbd)));
                break;
            }
            case 0x75888: { /* D503201F nop  */

                break;
            }
            case 0x7588c: { /* F90007E2 str x2, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 2));
                break;
            }
            case 0x75890: { /* F90003E8 str x8, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 8));
                break;
            }
            case 0x75894: { /* 70C8BE00 adr x0, #S+07057 */
                set(h, 0, (h->base + UINT64_C(0x7057)));
                break;
            }
            case 0x75898: { /* D503201F nop  */

                break;
            }
            case 0x7589c: { /* 94007C7A bl #S+94a84 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x94a84));
                break;
            }
            case 0x758a0: { /* 30C8B8E8 adr x8, #S+06fbd */
                set(h, 8, (h->base + UINT64_C(0x6fbd)));
                break;
            }
            case 0x758a4: { /* D503201F nop  */

                break;
            }
            case 0x758a8: { /* F90007E3 str x3, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 3));
                break;
            }
            case 0x758ac: { /* F90003E8 str x8, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 8));
                break;
            }
            case 0x758b0: { /* 70C8BDE0 adr x0, #S+0706f */
                set(h, 0, (h->base + UINT64_C(0x706f)));
                break;
            }
            case 0x758b4: { /* D503201F nop  */

                break;
            }
            case 0x758b8: { /* 94007C73 bl #S+94a84 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x94a84));
                break;
            }
            case 0x758bc: { /* 30C8B808 adr x8, #S+06fbd */
                set(h, 8, (h->base + UINT64_C(0x6fbd)));
                break;
            }
            case 0x758c0: { /* D503201F nop  */

                break;
            }
            case 0x758c4: { /* A9008FE2 stp x2, x3, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 2, 3);
                break;
            }
            case 0x758c8: { /* F90003E8 str x8, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 8));
                break;
            }
            case 0x758cc: { /* 30C8BDC0 adr x0, #S+07085 */
                set(h, 0, (h->base + UINT64_C(0x7085)));
                break;
            }
            case 0x758d0: { /* D503201F nop  */

                break;
            }
            case 0x758d4: { /* 94007C6C bl #S+94a84 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x94a84));
                break;
            }
            case 0x758d8: { /* D53CD044 mrs x4, tpidr_el2 */
                set(h, 4, action(h, 12, UINT64_C(0xd53cd044), UINT64_C(0xd53cd044), 0));
                break;
            }
            case 0x758dc: { /* 17FFFF02 b #S+754e4 */
                next = (h->base + UINT64_C(0x754e4));
                break;
            }
            case 0x758e0: { /* 10C8B728 adr x8, #S+06fc4 */
                set(h, 8, (h->base + UINT64_C(0x6fc4)));
                break;
            }
            case 0x758e4: { /* D503201F nop  */

                break;
            }
            case 0x758e8: { /* 1400004F b #S+75a24 */
                next = (h->base + UINT64_C(0x75a24));
                break;
            }
            case 0x758ec: { /* A901AFE8 stp x8, x11, [sp, #0x18] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x18)), 8, 11);
                break;
            }
            case 0x758f0: { /* 10C8B6A9 adr x9, #S+06fc4 */
                set(h, 9, (h->base + UINT64_C(0x6fc4)));
                break;
            }
            case 0x758f4: { /* D503201F nop  */

                break;
            }
            case 0x758f8: { /* A9009BE5 stp x5, x6, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 5, 6);
                break;
            }
            case 0x758fc: { /* F90003E9 str x9, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 9));
                break;
            }
            case 0x75900: { /* 14000054 b #S+75a50 */
                next = (h->base + UINT64_C(0x75a50));
                break;
            }
            case 0x75904: { /* 50C8B6A8 adr x8, #S+06fda */
                set(h, 8, (h->base + UINT64_C(0x6fda)));
                break;
            }
            case 0x75908: { /* D503201F nop  */

                break;
            }
            case 0x7590c: { /* A9008BEB stp x11, x2, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 11, 2);
                break;
            }
            case 0x75910: { /* 14000047 b #S+75a2c */
                next = (h->base + UINT64_C(0x75a2c));
                break;
            }
            case 0x75914: { /* F90013EB str x11, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 11));
                break;
            }
            case 0x75918: { /* 50C8B60B adr x11, #S+06fda */
                set(h, 11, (h->base + UINT64_C(0x6fda)));
                break;
            }
            case 0x7591c: { /* D503201F nop  */

                break;
            }
            case 0x75920: { /* 14000017 b #S+7597c */
                next = (h->base + UINT64_C(0x7597c));
                break;
            }
            case 0x75924: { /* 30C8B608 adr x8, #S+06fe5 */
                set(h, 8, (h->base + UINT64_C(0x6fe5)));
                break;
            }
            case 0x75928: { /* D503201F nop  */

                break;
            }
            case 0x7592c: { /* A9008FEA stp x10, x3, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 10, 3);
                break;
            }
            case 0x75930: { /* 1400003F b #S+75a2c */
                next = (h->base + UINT64_C(0x75a2c));
                break;
            }
            case 0x75934: { /* F90013EB str x11, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 11));
                break;
            }
            case 0x75938: { /* 30C8B56B adr x11, #S+06fe5 */
                set(h, 11, (h->base + UINT64_C(0x6fe5)));
                break;
            }
            case 0x7593c: { /* D503201F nop  */

                break;
            }
            case 0x75940: { /* 1400000F b #S+7597c */
                next = (h->base + UINT64_C(0x7597c));
                break;
            }
            case 0x75944: { /* 10C8B568 adr x8, #S+06ff0 */
                set(h, 8, (h->base + UINT64_C(0x6ff0)));
                break;
            }
            case 0x75948: { /* D503201F nop  */

                break;
            }
            case 0x7594c: { /* 14000007 b #S+75968 */
                next = (h->base + UINT64_C(0x75968));
                break;
            }
            case 0x75950: { /* F90013EB str x11, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 11));
                break;
            }
            case 0x75954: { /* 10C8B4EB adr x11, #S+06ff0 */
                set(h, 11, (h->base + UINT64_C(0x6ff0)));
                break;
            }
            case 0x75958: { /* D503201F nop  */

                break;
            }
            case 0x7595c: { /* 14000008 b #S+7597c */
                next = (h->base + UINT64_C(0x7597c));
                break;
            }
            case 0x75960: { /* 70C8B4C8 adr x8, #S+06ffb */
                set(h, 8, (h->base + UINT64_C(0x6ffb)));
                break;
            }
            case 0x75964: { /* D503201F nop  */

                break;
            }
            case 0x75968: { /* A900AFEA stp x10, x11, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 10, 11);
                break;
            }
            case 0x7596c: { /* 14000030 b #S+75a2c */
                next = (h->base + UINT64_C(0x75a2c));
                break;
            }
            case 0x75970: { /* F90013EB str x11, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 11));
                break;
            }
            case 0x75974: { /* 70C8B42B adr x11, #S+06ffb */
                set(h, 11, (h->base + UINT64_C(0x6ffb)));
                break;
            }
            case 0x75978: { /* D503201F nop  */

                break;
            }
            case 0x7597c: { /* A9012BE9 stp x9, x10, [sp, #0x10] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x10)), 9, 10);
                break;
            }
            case 0x75980: { /* A90023EB stp x11, x8, [sp] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x0)), 11, 8);
                break;
            }
            case 0x75984: { /* 14000033 b #S+75a50 */
                next = (h->base + UINT64_C(0x75a50));
                break;
            }
            case 0x75988: { /* 70C925C8 adr x8, #S+07e43 */
                set(h, 8, (h->base + UINT64_C(0x7e43)));
                break;
            }
            case 0x7598c: { /* D503201F nop  */

                break;
            }
            case 0x75990: { /* 14000025 b #S+75a24 */
                next = (h->base + UINT64_C(0x75a24));
                break;
            }
            case 0x75994: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x75998: { /* 70C92548 adr x8, #S+07e43 */
                set(h, 8, (h->base + UINT64_C(0x7e43)));
                break;
            }
            case 0x7599c: { /* D503201F nop  */

                break;
            }
            case 0x759a0: { /* 1400002A b #S+75a48 */
                next = (h->base + UINT64_C(0x75a48));
                break;
            }
            case 0x759a4: { /* 10C8B028 adr x8, #S+06fa8 */
                set(h, 8, (h->base + UINT64_C(0x6fa8)));
                break;
            }
            case 0x759a8: { /* D503201F nop  */

                break;
            }
            case 0x759ac: { /* F9000BE2 str x2, [sp, #0x10] */
                write_value(h, (reg(h, 31) + UINT64_C(0x10)), 8, carrier(h, 2));
                break;
            }
            case 0x759b0: { /* 1400001E b #S+75a28 */
                next = (h->base + UINT64_C(0x75a28));
                break;
            }
            case 0x759b4: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x759b8: { /* 10C8AF88 adr x8, #S+06fa8 */
                set(h, 8, (h->base + UINT64_C(0x6fa8)));
                break;
            }
            case 0x759bc: { /* D503201F nop  */

                break;
            }
            case 0x759c0: { /* 14000022 b #S+75a48 */
                next = (h->base + UINT64_C(0x75a48));
                break;
            }
            case 0x759c4: { /* 70C8AF48 adr x8, #S+06faf */
                set(h, 8, (h->base + UINT64_C(0x6faf)));
                break;
            }
            case 0x759c8: { /* D503201F nop  */

                break;
            }
            case 0x759cc: { /* F9000BE3 str x3, [sp, #0x10] */
                write_value(h, (reg(h, 31) + UINT64_C(0x10)), 8, carrier(h, 3));
                break;
            }
            case 0x759d0: { /* 14000016 b #S+75a28 */
                next = (h->base + UINT64_C(0x75a28));
                break;
            }
            case 0x759d4: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x759d8: { /* 70C8AEA8 adr x8, #S+06faf */
                set(h, 8, (h->base + UINT64_C(0x6faf)));
                break;
            }
            case 0x759dc: { /* D503201F nop  */

                break;
            }
            case 0x759e0: { /* 1400001A b #S+75a48 */
                next = (h->base + UINT64_C(0x75a48));
                break;
            }
            case 0x759e4: { /* 50C8AE88 adr x8, #S+06fb6 */
                set(h, 8, (h->base + UINT64_C(0x6fb6)));
                break;
            }
            case 0x759e8: { /* D503201F nop  */

                break;
            }
            case 0x759ec: { /* 1400000E b #S+75a24 */
                next = (h->base + UINT64_C(0x75a24));
                break;
            }
            case 0x759f0: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x759f4: { /* 50C8AE08 adr x8, #S+06fb6 */
                set(h, 8, (h->base + UINT64_C(0x6fb6)));
                break;
            }
            case 0x759f8: { /* D503201F nop  */

                break;
            }
            case 0x759fc: { /* 14000013 b #S+75a48 */
                next = (h->base + UINT64_C(0x75a48));
                break;
            }
            case 0x75a00: { /* 30C8ADE8 adr x8, #S+06fbd */
                set(h, 8, (h->base + UINT64_C(0x6fbd)));
                break;
            }
            case 0x75a04: { /* D503201F nop  */

                break;
            }
            case 0x75a08: { /* 14000007 b #S+75a24 */
                next = (h->base + UINT64_C(0x75a24));
                break;
            }
            case 0x75a0c: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x75a10: { /* 30C8AD68 adr x8, #S+06fbd */
                set(h, 8, (h->base + UINT64_C(0x6fbd)));
                break;
            }
            case 0x75a14: { /* D503201F nop  */

                break;
            }
            case 0x75a18: { /* 1400000C b #S+75a48 */
                next = (h->base + UINT64_C(0x75a48));
                break;
            }
            case 0x75a1c: { /* 50C92168 adr x8, #S+07e4a */
                set(h, 8, (h->base + UINT64_C(0x7e4a)));
                break;
            }
            case 0x75a20: { /* D503201F nop  */

                break;
            }
            case 0x75a24: { /* F9000BF3 str x19, [sp, #0x10] */
                write_value(h, (reg(h, 31) + UINT64_C(0x10)), 8, carrier(h, 19));
                break;
            }
            case 0x75a28: { /* F90007E7 str x7, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 7));
                break;
            }
            case 0x75a2c: { /* F90003E8 str x8, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 8));
                break;
            }
            case 0x75a30: { /* 10C8B3C0 adr x0, #S+070a8 */
                set(h, 0, (h->base + UINT64_C(0x70a8)));
                break;
            }
            case 0x75a34: { /* D503201F nop  */

                break;
            }
            case 0x75a38: { /* 94007C13 bl #S+94a84 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x94a84));
                break;
            }
            case 0x75a3c: { /* F90013F3 str x19, [sp, #0x20] */
                write_value(h, (reg(h, 31) + UINT64_C(0x20)), 8, carrier(h, 19));
                break;
            }
            case 0x75a40: { /* 50C92048 adr x8, #S+07e4a */
                set(h, 8, (h->base + UINT64_C(0x7e4a)));
                break;
            }
            case 0x75a44: { /* D503201F nop  */

                break;
            }
            case 0x75a48: { /* A9011FE6 stp x6, x7, [sp, #0x10] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x10)), 6, 7);
                break;
            }
            case 0x75a4c: { /* A90017E8 stp x8, x5, [sp] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x0)), 8, 5);
                break;
            }
            case 0x75a50: { /* 70C8B4A0 adr x0, #S+070e7 */
                set(h, 0, (h->base + UINT64_C(0x70e7)));
                break;
            }
            case 0x75a54: { /* D503201F nop  */

                break;
            }
            case 0x75a58: { /* 94007C0B bl #S+94a84 */
                set(h, 30, h->pc + 4); next = (h->base + UINT64_C(0x94a84));
                break;
            }
            case 0x75a5c: { /* 70C8AB88 adr x8, #S+06fcf */
                set(h, 8, (h->base + UINT64_C(0x6fcf)));
                break;
            }
            case 0x75a60: { /* D503201F nop  */

                break;
            }
            case 0x75a64: { /* A90097E4 stp x4, x5, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 4, 5);
                break;
            }
            case 0x75a68: { /* 17FFFFF1 b #S+75a2c */
                next = (h->base + UINT64_C(0x75a2c));
                break;
            }
            case 0x75a6c: { /* A901B3E9 stp x9, x12, [sp, #0x18] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x18)), 9, 12);
                break;
            }
            case 0x75a70: { /* 70C8AAEA adr x10, #S+06fcf */
                set(h, 10, (h->base + UINT64_C(0x6fcf)));
                break;
            }
            case 0x75a74: { /* D503201F nop  */

                break;
            }
            case 0x75a78: { /* A900AFE8 stp x8, x11, [sp, #8] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x8)), 8, 11);
                break;
            }
            case 0x75a7c: { /* F90003EA str x10, [sp] */
                write_value(h, (reg(h, 31) + UINT64_C(0x0)), 8, carrier(h, 10));
                break;
            }
            case 0x75a80: { /* 17FFFFF4 b #S+75a50 */
                next = (h->base + UINT64_C(0x75a50));
                break;
            }
            case 0x768b4: { /* D503245F bti c */

                break;
            }
            case 0x768b8: { /* D0FFFF08 adrp x8, #S+58000 */
                set(h, 8, ((h->pc & ~UINT64_C(0xfff)) + UINT64_C(0xfffffffffffe2000)));
                break;
            }
            case 0x768bc: { /* 39604108 ldrb w8, [x8, #0x810] */
                set(h, 8, (uint32_t)(read_value(h, (reg(h, 8) + UINT64_C(0x810)), 1)));
                break;
            }
            case 0x768c0: { /* 34000048 cbz w8, #S+768c8 */
                if ((uint32_t)reg(h, 8) == 0) next = (h->base + UINT64_C(0x768c8));
                break;
            }
            case 0x768c4: { /* D65F03C0 ret  */
                next = reg(h, 30);
                break;
            }
            case 0x768c8: { /* D2E80008 mov x8, #0x4000000000000000 */
                set(h, 8, UINT64_C(0x4000000000000000));
                break;
            }
            case 0x768cc: { /* D518B548 msr s3_0_c11_c5_2, x8 */
                (void)action(h, 13, UINT64_C(0xd518b548), reg(h, 8), 0);
                break;
            }
            case 0x768d0: { /* D518B568 msr s3_0_c11_c5_3, x8 */
                (void)action(h, 13, UINT64_C(0xd518b568), reg(h, 8), 0);
                break;
            }
            case 0x768d4: { /* D518B588 msr s3_0_c11_c5_4, x8 */
                (void)action(h, 13, UINT64_C(0xd518b588), reg(h, 8), 0);
                break;
            }
            case 0x768d8: { /* D518B5A8 msr s3_0_c11_c5_5, x8 */
                (void)action(h, 13, UINT64_C(0xd518b5a8), reg(h, 8), 0);
                break;
            }
            case 0x768dc: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x768e0: { /* D508871F tlbi vmalle1 */
                (void)action(h, 14, UINT64_C(0xd508871f), UINT64_C(0xd508871f), 0);
                break;
            }
            case 0x768e4: { /* D503363F dsb nshnxs */
                (void)action(h, 11, UINT64_C(0xd503363f), UINT64_C(0xd503363f), 0);
                break;
            }
            case 0x768e8: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x768ec: { /* D2803348 mov x8, #0x19a */
                set(h, 8, UINT64_C(0x19a));
                break;
            }
            case 0x768f0: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x768f4: { /* F2E80008 movk x8, #0x4000, lsl #48 */
                movk(h, 8, UINT64_C(0x4000), 48);
                break;
            }
            case 0x768f8: { /* D518B548 msr s3_0_c11_c5_2, x8 */
                (void)action(h, 13, UINT64_C(0xd518b548), reg(h, 8), 0);
                break;
            }
            case 0x768fc: { /* D2805548 mov x8, #0x2aa */
                set(h, 8, UINT64_C(0x2aa));
                break;
            }
            case 0x76900: { /* F2A01348 movk x8, #0x9a, lsl #16 */
                movk(h, 8, UINT64_C(0x9a), 16);
                break;
            }
            case 0x76904: { /* F2E80008 movk x8, #0x4000, lsl #48 */
                movk(h, 8, UINT64_C(0x4000), 48);
                break;
            }
            case 0x76908: { /* D518B568 msr s3_0_c11_c5_3, x8 */
                (void)action(h, 13, UINT64_C(0xd518b568), reg(h, 8), 0);
                break;
            }
            case 0x7690c: { /* D2804D48 mov x8, #0x26a */
                set(h, 8, UINT64_C(0x26a));
                break;
            }
            case 0x76910: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x76914: { /* F2E80008 movk x8, #0x4000, lsl #48 */
                movk(h, 8, UINT64_C(0x4000), 48);
                break;
            }
            case 0x76918: { /* D518B588 msr s3_0_c11_c5_4, x8 */
                (void)action(h, 13, UINT64_C(0xd518b588), reg(h, 8), 0);
                break;
            }
            case 0x7691c: { /* D2805528 mov x8, #0x2a9 */
                set(h, 8, UINT64_C(0x2a9));
                break;
            }
            case 0x76920: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x76924: { /* F2E80008 movk x8, #0x4000, lsl #48 */
                movk(h, 8, UINT64_C(0x4000), 48);
                break;
            }
            case 0x76928: { /* D518B5A8 msr s3_0_c11_c5_5, x8 */
                (void)action(h, 13, UINT64_C(0xd518b5a8), reg(h, 8), 0);
                break;
            }
            case 0x7692c: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x76930: { /* D508871F tlbi vmalle1 */
                (void)action(h, 14, UINT64_C(0xd508871f), UINT64_C(0xd508871f), 0);
                break;
            }
            case 0x76934: { /* D503363F dsb nshnxs */
                (void)action(h, 11, UINT64_C(0xd503363f), UINT64_C(0xd503363f), 0);
                break;
            }
            case 0x76938: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x7693c: { /* D2803348 mov x8, #0x19a */
                set(h, 8, UINT64_C(0x19a));
                break;
            }
            case 0x76940: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x76944: { /* F2F80008 movk x8, #0xc000, lsl #48 */
                movk(h, 8, UINT64_C(0xc000), 48);
                break;
            }
            case 0x76948: { /* D518B548 msr s3_0_c11_c5_2, x8 */
                (void)action(h, 13, UINT64_C(0xd518b548), reg(h, 8), 0);
                break;
            }
            case 0x7694c: { /* D2805548 mov x8, #0x2aa */
                set(h, 8, UINT64_C(0x2aa));
                break;
            }
            case 0x76950: { /* F2A01348 movk x8, #0x9a, lsl #16 */
                movk(h, 8, UINT64_C(0x9a), 16);
                break;
            }
            case 0x76954: { /* F2F80008 movk x8, #0xc000, lsl #48 */
                movk(h, 8, UINT64_C(0xc000), 48);
                break;
            }
            case 0x76958: { /* D518B568 msr s3_0_c11_c5_3, x8 */
                (void)action(h, 13, UINT64_C(0xd518b568), reg(h, 8), 0);
                break;
            }
            case 0x7695c: { /* D2804D48 mov x8, #0x26a */
                set(h, 8, UINT64_C(0x26a));
                break;
            }
            case 0x76960: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x76964: { /* F2F80008 movk x8, #0xc000, lsl #48 */
                movk(h, 8, UINT64_C(0xc000), 48);
                break;
            }
            case 0x76968: { /* D518B588 msr s3_0_c11_c5_4, x8 */
                (void)action(h, 13, UINT64_C(0xd518b588), reg(h, 8), 0);
                break;
            }
            case 0x7696c: { /* D2805528 mov x8, #0x2a9 */
                set(h, 8, UINT64_C(0x2a9));
                break;
            }
            case 0x76970: { /* F2A01548 movk x8, #0xaa, lsl #16 */
                movk(h, 8, UINT64_C(0xaa), 16);
                break;
            }
            case 0x76974: { /* F2F80008 movk x8, #0xc000, lsl #48 */
                movk(h, 8, UINT64_C(0xc000), 48);
                break;
            }
            case 0x76978: { /* D518B5A8 msr s3_0_c11_c5_5, x8 */
                (void)action(h, 13, UINT64_C(0xd518b5a8), reg(h, 8), 0);
                break;
            }
            case 0x7697c: { /* D5033FDF isb  */
                (void)action(h, 11, UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf), 0);
                break;
            }
            case 0x76980: { /* D65F03C0 ret  */
                next = reg(h, 30);
                break;
            }
            case 0x94a84: { /* D503237F pacibsp  */
                set(h, 30, action(h, 17, UINT64_C(0xd503237f), reg(h, 30), reg(h, 31)));
                break;
            }
            case 0x94a88: { /* D10083FF sub sp, sp, #0x20 */
                set(h, 31, (reg(h, 31) - UINT64_C(0x20)));
                break;
            }
            case 0x94a8c: { /* A9017BFD stp x29, x30, [sp, #0x10] */
                store_pair(h, (reg(h, 31) + UINT64_C(0x10)), 29, 30);
                break;
            }
            case 0x94a90: { /* 910043FD add x29, sp, #0x10 */
                set(h, 29, (reg(h, 31) + UINT64_C(0x10)));
                break;
            }
            case 0x94a94: { /* 910043A8 add x8, x29, #0x10 */
                set(h, 8, (reg(h, 29) + UINT64_C(0x10)));
                break;
            }
            case 0x94a98: { /* F90007E8 str x8, [sp, #8] */
                write_value(h, (reg(h, 31) + UINT64_C(0x8)), 8, carrier(h, 8));
                break;
            }
            case 0x94a9c: { /* 910043A1 add x1, x29, #0x10 */
                set(h, 1, (reg(h, 29) + UINT64_C(0x10)));
                break;
            }
            case 0x94aa0: { /* 97FFFF4D bl #S+947d4 */
                set(h, 30, h->pc + 4); pending(h, (h->base + UINT64_C(0x947d4)));
                break;
            }
            default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

/* The modified automatic H lives in the caller of setjmp. C11 longjmp
 * therefore leaves every CPU/result byte defined when execute returns. */
static void execute(H *h, unsigned input_present) {
    if (setjmp(h->fault)) return;
    if (!input_present || h->pc != h->base + 0x74fa4)
        halt(h, 4, h->pc, h->pc, 0);
    run(h);
}

int vm_sptm_post_guard_state_at_reference(
    const mapper_bus *bus, U image_base, U entry,
    const sptm_post_guard_state *input, U boundary,
    sptm_post_guard_result *result, sptm_post_guard_state *output) {
    if (!result) return 4;
    H h = {.bus = bus, .result = result, .base = image_base,
           .pc = entry, .boundary = boundary};
    if (input) h.state = *input;
    memset(result, 0, sizeof(*result));
    for (unsigned n = 0; n < 31; ++n)
        h.produced[n] = h.state.known_mask >> n & 1 ? UINT64_MAX : 0;
    execute(&h, input != NULL);
    result->value = h.state.x[0];
    if (output) *output = h.state;
    return (int)result->status;
}

static void execute_resume(H *h, unsigned input_present, U saved_known_mask) {
    if (setjmp(h->fault)) return;
    U offset = h->pc - h->base;
    if (!input_present || (offset != 0x7534c && offset != 0x75354 &&
                           offset != 0x75508 && offset != 0x75634))
        halt(h, 4, h->pc, h->pc, 0);
    U sp = reg(h, 31);
    static const unsigned registers[4] = {20, 19, 29, 30};
    for (unsigned i = 0; i < 4; ++i) {
        h->saved[i].address = sp + 0x30 + i * 8;
        h->saved[i].known = (unsigned)(saved_known_mask >> registers[i] & 1);
        h->saved[i].present = 1;
    }
    run(h);
}

int vm_sptm_post_guard_resume_state_at_reference(
    const mapper_bus *bus, U image_base, U entry,
    const sptm_post_guard_state *input, U saved_known_mask, U boundary,
    sptm_post_guard_result *result, sptm_post_guard_state *output) {
    if (!result) return 4;
    H h = {.bus = bus, .result = result, .base = image_base,
           .pc = entry, .boundary = boundary};
    if (input) h.state = *input;
    memset(result, 0, sizeof(*result));
    for (unsigned n = 0; n < 31; ++n)
        h.produced[n] = h.state.known_mask >> n & 1 ? UINT64_MAX : 0;
    execute_resume(&h, input != NULL, saved_known_mask);
    result->value = h.state.x[0];
    if (output) *output = h.state;
    return (int)result->status;
}
