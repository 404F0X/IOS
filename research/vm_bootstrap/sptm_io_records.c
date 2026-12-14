/* Normal T8132 startup: select sorted DT IO ranges, publish16B summary
 * records, call the actual shared8829C mapper, then reject overlap.
 * Fixed source instructions below are not a decoder or a saved trace.
 */
#include "sptm_io_records.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    sptm_boot_allocate_state *state;
    sptm_entry_slot_cpu_map_result *result;
    jmp_buf fault;
} H;
#define S(x) (h->base + UINT64_C(0x##x))

static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    longjmp(h->fault, 1);
}
static U reg(H *h, unsigned n) {
    if (n == 31) {
        if (!h->state->sp_known) halt(h, 5, h->pc, 31, 8);
        return h->state->sp;
    }
    if (!(h->state->known_mask & (UINT64_C(1) << n)))
        halt(h, 5, h->pc, n, 8);
    return h->state->x[n];
}
static void set(H *h, unsigned n, U value) {
    h->state->x[n] = value;
    h->state->known_mask |= UINT64_C(1) << n;
}
static void move(H *h, unsigned to, unsigned from) {
    h->state->x[to] = h->state->x[from];
    h->state->known_mask = (h->state->known_mask & ~(UINT64_C(1) << to)) |
        (((h->state->known_mask >> from) & 1) << to);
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
    if (width < 8) value &= (UINT64_C(1) << (width * 8)) - 1;
    if (!h->bus || !h->bus->write ||
        !h->bus->write(h->bus->opaque, h->pc, address, width, value))
        halt(h, 2, h->pc, address, width);
    h->result->writes++;
}
static void load_pair(H *h, U address, unsigned first, unsigned second) {
    U a = read_value(h, address, 8), b = read_value(h, address + 8, 8);
    set(h, first, a);
    set(h, second, b);
}
static void store_pair(H *h, U address, unsigned first, unsigned second, unsigned width) {
    U a = reg(h, first), b = reg(h, second);
    write_value(h, address, width, a);
    write_value(h, address + width, width, b);
}
static void compare(H *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX;
    U sign = UINT64_C(1) << (bits - 1);
    a &= mask;
    b &= mask;
    U value = (a - b) & mask;
    h->state->nzcv = (value & sign ? 8 : 0) | (!value ? 4 : 0) |
        (a >= b ? 2 : 0) | ((a ^ b) & (a ^ value) & sign ? 1 : 0);
    h->state->nzcv_known = 1;
}
enum { EQ, NE, HS, LO, HI, LS };
static unsigned condition(H *h, unsigned code) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 4);
    U f = h->state->nzcv;
    switch (code) {
    case EQ: return (f & 4) != 0;
    case NE: return (f & 4) == 0;
    case HS: return (f & 2) != 0;
    case LO: return (f & 2) == 0;
    case HI: return (f & 6) == 2;
    default: return (f & 2) == 0 || (f & 4) != 0;
    }
}
static void mapping(H *h) {
    sptm_entry_slot_cpu_map_result result;
    sptm_boot_allocate_state next;
    int status = vm_sptm_entry_slot_cpu_map_call_reference(
        h->bus, h->base, h->pc, h->state, &result, &next);
    *h->state = next;
    h->result->reads += result.reads;
    h->result->writes += result.writes;
    h->result->actions += result.actions;
    h->result->reservations += result.reservations;
    h->result->commits += result.commits;
    h->result->mappings += result.mappings;
    if (status) halt(h, (unsigned)status, result.stop, result.missing, result.width);
    if (result.stop != S(8a280)) halt(h, 4, result.stop, result.stop, 0);
}

/* H, result and state live in the caller, outside the setjmp function. */
static void execute(H *h) {
    if (setjmp(h->fault)) return;
    if (h->pc != S(8a234) && h->pc != S(8a27c) && h->pc != S(8a280))
        halt(h, 4, h->pc, h->pc, 0);
    if (h->boundary < S(8a234) || h->boundary > S(8a3e0) || (h->boundary & 3))
        halt(h, 4, h->pc, h->boundary, 0);
    for (;;) {
        if (h->pc == h->boundary || h->pc == S(8a3e0)) {
            h->result->stop = h->pc;
            return;
        }
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x8a234: { /* B9413B68 ldr w8, [x27, #0x138] */
            set(h, 8, read_value(h, reg(h, 27) + 0x138, 4)); break;
        }
        case 0x8a238: { /* 34000CE8 cbz w8, #8a3d4 */
            if (!(uint32_t)reg(h, 8)) next = S(8a3d4);
            break;
        }
        case 0x8a23c: { /* F9001FFA str x26, [sp, #0x38] */
            write_value(h, reg(h, 31) + 0x38, 8, reg(h, 26)); break;
        }
        case 0x8a240: { /* D2800013 mov x19, #0 */
            set(h, 19, 0); break;
        }
        case 0x8a244: { /* D2800015 mov x21, #0 */
            set(h, 21, 0); break;
        }
        case 0x8a248: { /* 528929F6 mov w22, #0x494f */
            set(h, 22, 0x494f); break;
        }
        case 0x8a24c: { /* 72AA6976 movk w22, #0x534b, lsl #16 */
            set(h, 22, ((uint32_t)reg(h, 22) & 0xffff) | UINT64_C(0x534b0000)); break;
        }
        case 0x8a250: { /* F0FFFE78 adrp x24, #59000 */
            set(h, 24, (h->pc & ~UINT64_C(0xfff)) - 0x31000); break;
        }
        case 0x8a254: { /* 528000FC mov w28, #7 */
            set(h, 28, 7); break;
        }
        case 0x8a258: { /* B00000FA adrp x26, #a7000 */
            set(h, 26, (h->pc & ~UINT64_C(0xfff)) + 0x1d000); break;
        }
        case 0x8a25c: { /* 14000011 b #8a2a0 */
            next = S(8a2a0); break;
        }
        case 0x8a260: { /* 52800348 mov w8, #0x1a */
            set(h, 8, 0x1a); break;
        }
        case 0x8a264: { /* 39000168 strb w8, [x11] */
            write_value(h, reg(h, 11), 1, reg(h, 8)); break;
        }
        case 0x8a268: { /* B900052A str w10, [x9, #4] */
            write_value(h, reg(h, 9) + 4, 4, reg(h, 10)); break;
        }
        case 0x8a26c: { /* 79001121 strh w1, [x9, #8] */
            write_value(h, reg(h, 9) + 8, 2, reg(h, 1)); break;
        }
        case 0x8a270: { /* 3900293C strb w28, [x9, #0xa] */
            write_value(h, reg(h, 9) + 0xa, 1, reg(h, 28)); break;
        }
        case 0x8a274: { /* B94E3B48 ldr w8, [x26, #0xe38] */
            set(h, 8, read_value(h, reg(h, 26) + 0xe38, 4)); break;
        }
        case 0x8a278: { /* B9000128 str w8, [x9] */
            write_value(h, reg(h, 9), 4, reg(h, 8)); break;
        }
        case 0x8a27c: { /* 97FFF808 bl #8829c */
            mapping(h); break;
        }
        case 0x8a280: { /* B944CB28 ldr w8, [x25, #0x4c8] */
            set(h, 8, read_value(h, reg(h, 25) + 0x4c8, 4)); break;
        }
        case 0x8a284: { /* 11000508 add w8, w8, #1 */
            set(h, 8, (uint32_t)(reg(h, 8) + 1)); break;
        }
        case 0x8a288: { /* B904CB28 str w8, [x25, #0x4c8] */
            write_value(h, reg(h, 25) + 0x4c8, 4, reg(h, 8)); break;
        }
        case 0x8a28c: { /* 910006B5 add x21, x21, #1 */
            set(h, 21, reg(h, 21) + 1); break;
        }
        case 0x8a290: { /* B9413B68 ldr w8, [x27, #0x138] */
            set(h, 8, read_value(h, reg(h, 27) + 0x138, 4)); break;
        }
        case 0x8a294: { /* 91006273 add x19, x19, #0x18 */
            set(h, 19, reg(h, 19) + 0x18); break;
        }
        case 0x8a298: { /* EB0802BF cmp x21, x8 */
            compare(h, reg(h, 21), reg(h, 8), 64); break;
        }
        case 0x8a29c: { /* 540006C2 b.hs #8a374 */
            if (condition(h, HS)) next = S(8a374);
            break;
        }
        case 0x8a2a0: { /* F9409A8A ldr x10, [x20, #0x130] */
            set(h, 10, read_value(h, reg(h, 20) + 0x130, 8)); break;
        }
        case 0x8a2a4: { /* F8BFC2E8 ldapr x8, [x23] */
            set(h, 8, read_value(h, reg(h, 23), 8)); break;
        }
        case 0x8a2a8: { /* 37385188 tbnz w8, #7, #8acd8 */
            if ((uint32_t)reg(h, 8) & 0x80) next = S(8acd8);
            break;
        }
        case 0x8a2ac: { /* 8B130149 add x9, x10, x19 */
            set(h, 9, reg(h, 10) + reg(h, 19)); break;
        }
        case 0x8a2b0: { /* B9401528 ldr w8, [x9, #0x14] */
            set(h, 8, read_value(h, reg(h, 9) + 0x14, 4)); break;
        }
        case 0x8a2b4: { /* 6B16011F cmp w8, w22 */
            compare(h, reg(h, 8), reg(h, 22), 32); break;
        }
        case 0x8a2b8: { /* 54000060 b.eq #8a2c4 */
            if (condition(h, EQ)) next = S(8a2c4);
            break;
        }
        case 0x8a2bc: { /* 3940452B ldrb w11, [x9, #0x11] */
            set(h, 11, read_value(h, reg(h, 9) + 0x11, 1)); break;
        }
        case 0x8a2c0: { /* 3637FE6B tbz w11, #6, #8a28c */
            if (!((uint32_t)reg(h, 11) & 0x40)) next = S(8a28c);
            break;
        }
        case 0x8a2c4: { /* F9400529 ldr x9, [x9, #8] */
            set(h, 9, read_value(h, reg(h, 9) + 8, 8)); break;
        }
        case 0x8a2c8: { /* D35EFD2B lsr x11, x9, #0x1e */
            set(h, 11, reg(h, 9) >> 30); break;
        }
        case 0x8a2cc: { /* B50050EB cbnz x11, #8ace8 */
            if (reg(h, 11)) next = S(8ace8);
            break;
        }
        case 0x8a2d0: { /* 8B13014A add x10, x10, x19 */
            set(h, 10, reg(h, 10) + reg(h, 19)); break;
        }
        case 0x8a2d4: { /* 3940414B ldrb w11, [x10, #0x10] */
            set(h, 11, read_value(h, reg(h, 10) + 0x10, 1)); break;
        }
        case 0x8a2d8: { /* 7100097F cmp w11, #2 */
            compare(h, reg(h, 11), 2, 32); break;
        }
        case 0x8a2dc: { /* 540000C0 b.eq #8a2f4 */
            if (condition(h, EQ)) next = S(8a2f4);
            break;
        }
        case 0x8a2e0: { /* 7100597F cmp w11, #0x16 */
            compare(h, reg(h, 11), 0x16, 32); break;
        }
        case 0x8a2e4: { /* 540000C0 b.eq #8a2fc */
            if (condition(h, EQ)) next = S(8a2fc);
            break;
        }
        case 0x8a2e8: { /* 71001D7F cmp w11, #7 */
            compare(h, reg(h, 11), 7, 32); break;
        }
        case 0x8a2ec: { /* 52800002 mov w2, #0 */
            set(h, 2, 0); break;
        }
        case 0x8a2f0: { /* 14000004 b #8a300 */
            next = S(8a300); break;
        }
        case 0x8a2f4: { /* 52800022 mov w2, #1 */
            set(h, 2, 1); break;
        }
        case 0x8a2f8: { /* 14000002 b #8a300 */
            next = S(8a300); break;
        }
        case 0x8a2fc: { /* 52800042 mov w2, #2 */
            set(h, 2, 2); break;
        }
        case 0x8a300: { /* B944CB2B ldr w11, [x25, #0x4c8] */
            set(h, 11, read_value(h, reg(h, 25) + 0x4c8, 4)); break;
        }
        case 0x8a304: { /* 7110017F cmp w11, #0x400 */
            compare(h, reg(h, 11), 0x400, 32); break;
        }
        case 0x8a308: { /* 54005002 b.hs #8ad08 */
            if (condition(h, HS)) next = S(8ad08);
            break;
        }
        case 0x8a30c: { /* F9400140 ldr x0, [x10] */
            set(h, 0, read_value(h, reg(h, 10), 8)); break;
        }
        case 0x8a310: { /* D503201F nop */
            break;
        }
        case 0x8a314: { /* 58E8C16A ldr x10, #5bb40 */
            set(h, 10, read_value(h, S(5bb40), 8)); break;
        }
        case 0x8a318: { /* D503201F nop */
            break;
        }
        case 0x8a31c: { /* 58E8C16C ldr x12, #5bb48 */
            set(h, 12, read_value(h, S(5bb48), 8)); break;
        }
        case 0x8a320: { /* EB00015F cmp x10, x0 */
            compare(h, reg(h, 10), reg(h, 0), 64); break;
        }
        case 0x8a324: { /* FA409180 ccmp x12, x0, #0, ls */
            if (condition(h, LS)) compare(h, reg(h, 12), reg(h, 0), 64);
            else { h->state->nzcv = 0; h->state->nzcv_known = 1; }
            break;
        }
        case 0x8a328: { /* 54004FC8 b.hi #8ad20 */
            if (condition(h, HI)) next = S(8ad20);
            break;
        }
        case 0x8a32c: { /* D34EFD21 lsr x1, x9, #0xe */
            set(h, 1, reg(h, 9) >> 14); break;
        }
        case 0x8a330: { /* 34005081 cbz w1, #8ad40 */
            if (!(uint32_t)reg(h, 1)) next = S(8ad40);
            break;
        }
        case 0x8a334: { /* F240341F tst x0, #0x3fff */
            U value = reg(h, 0) & 0x3fff;
            h->state->nzcv = value ? 0 : 4;
            h->state->nzcv_known = 1; break;
        }
        case 0x8a338: { /* 54005121 b.ne #8ad5c */
            if (condition(h, NE)) next = S(8ad5c);
            break;
        }
        case 0x8a33c: { /* F9426B09 ldr x9, [x24, #0x4d0] */
            set(h, 9, read_value(h, reg(h, 24) + 0x4d0, 8)); break;
        }
        case 0x8a340: { /* 8B0B1129 add x9, x9, x11, lsl #4 */
            set(h, 9, reg(h, 9) + (reg(h, 11) << 4)); break;
        }
        case 0x8a344: { /* 9100092B add x11, x9, #2 */
            set(h, 11, reg(h, 9) + 2); break;
        }
        case 0x8a348: { /* D34EFC0A lsr x10, x0, #0xe */
            set(h, 10, reg(h, 0) >> 14); break;
        }
        case 0x8a34c: { /* 91001129 add x9, x9, #4 */
            set(h, 9, reg(h, 9) + 4); break;
        }
        case 0x8a350: { /* 6B16011F cmp w8, w22 */
            compare(h, reg(h, 8), reg(h, 22), 32); break;
        }
        case 0x8a354: { /* 54FFF861 b.ne #8a260 */
            if (condition(h, NE)) next = S(8a260);
            break;
        }
        case 0x8a358: { /* 528006C8 mov w8, #0x36 */
            set(h, 8, 0x36); break;
        }
        case 0x8a35c: { /* 39000168 strb w8, [x11] */
            write_value(h, reg(h, 11), 1, reg(h, 8)); break;
        }
        case 0x8a360: { /* 79001121 strh w1, [x9, #8] */
            write_value(h, reg(h, 9) + 8, 2, reg(h, 1)); break;
        }
        case 0x8a364: { /* 3900293C strb w28, [x9, #0xa] */
            write_value(h, reg(h, 9) + 0xa, 1, reg(h, 28)); break;
        }
        case 0x8a368: { /* 12800008 mov w8, #-1 */
            set(h, 8, UINT64_C(0xffffffff)); break;
        }
        case 0x8a36c: { /* 29002928 stp w8, w10, [x9] */
            store_pair(h, reg(h, 9), 8, 10, 4); break;
        }
        case 0x8a370: { /* 17FFFFC4 b #8a280 */
            next = S(8a280); break;
        }
        case 0x8a374: { /* 7100091F cmp w8, #2 */
            compare(h, reg(h, 8), 2, 32); break;
        }
        case 0x8a378: { /* AA1703F8 mov x24, x23 */
            move(h, 24, 23); break;
        }
        case 0x8a37c: { /* A943F3FA ldp x26, x28, [sp, #0x38] */
            load_pair(h, reg(h, 31) + 0x38, 26, 28); break;
        }
        case 0x8a380: { /* D0FFFE77 adrp x23, #58000 */
            set(h, 23, (h->pc & ~UINT64_C(0xfff)) - 0x32000); break;
        }
        case 0x8a384: { /* 540002E3 b.lo #8a3e0 */
            if (condition(h, LO)) next = S(8a3e0);
            break;
        }
        case 0x8a388: { /* 51000509 sub w9, w8, #1 */
            set(h, 9, (uint32_t)(reg(h, 8) - 1)); break;
        }
        case 0x8a38c: { /* F9409A8A ldr x10, [x20, #0x130] */
            set(h, 10, read_value(h, reg(h, 20) + 0x130, 8)); break;
        }
        case 0x8a390: { /* 12800008 mov w8, #-1 */
            set(h, 8, UINT64_C(0xffffffff)); break;
        }
        case 0x8a394: { /* B4000269 cbz x9, #8a3e0 */
            if (!reg(h, 9)) next = S(8a3e0);
            break;
        }
        case 0x8a398: { /* A940314B ldp x11, x12, [x10] */
            load_pair(h, reg(h, 10), 11, 12); break;
        }
        case 0x8a39c: { /* F8418D4D ldr x13, [x10, #0x18]! */
            U address = reg(h, 10) + 0x18;
            U value = read_value(h, address, 8);
            set(h, 13, value); set(h, 10, address); break;
        }
        case 0x8a3a0: { /* 11000508 add w8, w8, #1 */
            set(h, 8, (uint32_t)(reg(h, 8) + 1)); break;
        }
        case 0x8a3a4: { /* D1000529 sub x9, x9, #1 */
            set(h, 9, reg(h, 9) - 1); break;
        }
        case 0x8a3a8: { /* 8B0B018B add x11, x12, x11 */
            set(h, 11, reg(h, 12) + reg(h, 11)); break;
        }
        case 0x8a3ac: { /* EB0D017F cmp x11, x13 */
            compare(h, reg(h, 11), reg(h, 13), 64); break;
        }
        case 0x8a3b0: { /* 54FFFF29 b.ls #8a394 */
            if (condition(h, LS)) next = S(8a394);
            break;
        }
        case 0x8a3b4: { /* 11000509 add w9, w8, #1 */
            set(h, 9, (uint32_t)(reg(h, 8) + 1)); break;
        }
        case 0x8a3b8: { /* 10C127CA adr x10, #c8b0 */
            set(h, 10, S(c8b0)); break;
        }
        case 0x8a3bc: { /* D503201F nop */
            break;
        }
        case 0x8a3c0: { /* A90023EA stp x10, x8, [sp] */
            store_pair(h, reg(h, 31), 10, 8, 8); break;
        }
        case 0x8a3c4: { /* F9000BE9 str x9, [sp, #0x10] */
            write_value(h, reg(h, 31) + 0x10, 8, reg(h, 9)); break;
        }
        case 0x8a3c8: { /* 30C125E0 adr x0, #c885 */
            set(h, 0, S(c885)); break;
        }
        case 0x8a3cc: { /* D503201F nop */
            break;
        }
        case 0x8a3d0: { /* 940029AD bl #94a84 */
            set(h, 30, next); halt(h, 4, S(94a84), S(94a84), 0); break;
        }
        case 0x8a3d4: { /* AA1703F8 mov x24, x23 */
            move(h, 24, 23); break;
        }
        case 0x8a3d8: { /* F94023FC ldr x28, [sp, #0x40] */
            set(h, 28, read_value(h, reg(h, 31) + 0x40, 8)); break;
        }
        case 0x8a3dc: { /* D0FFFE77 adrp x23, #58000 */
            set(h, 23, (h->pc & ~UINT64_C(0xfff)) - 0x32000); break;
        }
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_io_records_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (!input) {
        memset(out, 0, sizeof(*out));
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    *out = *input;
    H h = {.bus = bus, .base = base, .pc = entry,
           .boundary = boundary ? boundary : base + UINT64_C(0x8a3e0),
           .state = out, .result = result};
    execute(&h);
    return (int)result->status;
}
