/* SART startup caller, fixed original T8132 instructions. DT property
 * traversal belongs to the existing same-Bus typed726A0 component. */
#include "sptm_sart_parse.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    sptm_boot_allocate_state *state;
    sptm_io_ranges_result *result;
    jmp_buf fault;
} H;
#define S(x) (h->base + UINT64_C(0x##x))

static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    h->result->value = h->state->x[0];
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
static void compare32(H *h, U first, U second) {
    uint32_t a = (uint32_t)first, b = (uint32_t)second, v = a - b;
    h->state->nzcv = (v >> 31 ? 8 : 0) | (!v ? 4 : 0) |
        (a >= b ? 2 : 0) | (((a ^ b) & (a ^ v)) >> 31 ? 1 : 0);
    h->state->nzcv_known = 1;
}
static unsigned unequal(H *h) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 4);
    return !(h->state->nzcv & 4);
}
static void pending(H *h, U target, unsigned mask) {
    set(h, 30, h->pc + 4); /* The actual BL precedes the callee boundary. */
    service_table_call *call = &h->result->pending;
    *call = (service_table_call){.pc = h->pc, .target = target,
        .defined_argument_mask = mask, .return_pc = h->pc + 4};
    memcpy(call->arguments, h->state->x, sizeof(call->arguments));
    halt(h, 4, target, target, 0);
}
static void property(H *h) {
    U expected = h->pc + 4;
    set(h, 30, expected);
    sptm_io_ranges_result r;
    sptm_boot_allocate_state next;
    int status = vm_sptm_io_property_state_reference(h->bus, h->base,
        h->state, &r, &next);
    *h->state = next;
    h->result->reads += r.reads;
    h->result->writes += r.writes;
    h->result->actions += r.actions;
    if (status) {
        h->result->pending = r.pending;
        halt(h, (unsigned)status, r.stop, r.missing, r.width);
    }
    if (r.stop != expected) halt(h, 4, r.stop, r.stop, 0);
}
static unsigned implemented(U offset) {
    return !(offset & 3) && offset >= 0x7a684 && offset <= 0x7a724;
}

/* H, result and output state belong to the outer caller, outside setjmp. */
static void execute(H *h) {
    if (setjmp(h->fault)) return;
    if (!implemented(h->pc - h->base)) halt(h, 4, h->pc, h->pc, 0);
    if (h->boundary && !implemented(h->boundary - h->base))
        halt(h, 4, h->pc, h->boundary, 0);
    for (;;) {
        if (h->boundary && h->pc == h->boundary) {
            h->result->stop = h->pc;
            h->result->value = h->state->x[0];
            return;
        }
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x7a684: /* F9000FFF str xzr, [sp, #18] */
            write_value(h, reg(h, 31) + 0x18, 8, 0); break;
        case 0x7a688: /* A9401664 ldp x4, x5, [x19] */
            load_pair(h, reg(h, 19), 4, 5); break;
        case 0x7a68c: /* 50C7D821 adr x1, #a192 (reg) */
            set(h, 1, S(a192)); break;
        case 0x7a690: /* D503201F nop */ break;
        case 0x7a694: /* 910063E2 add x2, sp, #18 */
            set(h, 2, reg(h, 31) + 0x18); break;
        case 0x7a698: /* 910093E3 add x3, sp, #24 */
            set(h, 3, reg(h, 31) + 0x24); break;
        case 0x7a69c: /* AA1403E0 mov x0, x20 */
            move(h, 0, 20); break;
        case 0x7a6a0: /* 97FFE000 bl #726a0 */
            property(h); break;
        case 0x7a6a4: /* 7100041F cmp w0, #1 */
            compare32(h, reg(h, 0), 1); break;
        case 0x7a6a8: /* 54000821 b.ne #7a7ac */
            if (unequal(h)) next = S(7a7ac);
            break;
        case 0x7a6ac: /* B94027E8 ldr w8, [sp, #24] */
            set(h, 8, read_value(h, reg(h, 31) + 0x24, 4));
            h->result->source_bytes = h->state->x[8]; break;
        case 0x7a6b0: /* 7100411F cmp w8, #10 */
            compare32(h, reg(h, 8), 0x10); break;
        case 0x7a6b4: /* 54000821 b.ne #7a7b8 */
            if (unequal(h)) next = S(7a7b8);
            break;
        case 0x7a6b8: /* F9400FE8 ldr x8, [sp, #18] */
            set(h, 8, read_value(h, reg(h, 31) + 0x18, 8));
            h->result->source = h->state->x[8]; break;
        case 0x7a6bc: /* F9400509 ldr x9, [x8, #8] */
            set(h, 9, read_value(h, reg(h, 8) + 8, 8)); break;
        case 0x7a6c0: /* F9455ACA ldr x10, [x22, #ab0] */
            set(h, 10, read_value(h, reg(h, 22) + 0xab0, 8)); break;
        case 0x7a6c4: /* B9012149 str w9, [x10, #120] */
            write_value(h, reg(h, 10) + 0x120, 4, reg(h, 9)); break;
        case 0x7a6c8: /* D34E7D2A ubfx x10, x9, #e, #12 */
            set(h, 10, (reg(h, 9) >> 14) & 0x3ffff); break;
        case 0x7a6cc: /* B400088A cbz x10, #7a7dc */
            if (!reg(h, 10)) next = S(7a7dc);
            break;
        case 0x7a6d0: /* 92407D22 and x2, x9, #ffffffff */
            set(h, 2, (uint32_t)reg(h, 9)); break;
        case 0x7a6d4: /* F9400101 ldr x1, [x8] */
            set(h, 1, read_value(h, reg(h, 8), 8)); break;
        case 0x7a6d8: /* AA1303E0 mov x0, x19 */
            move(h, 0, 19); break;
        case 0x7a6dc: /* 94004FE6 bl #8e674 */
            pending(h, S(8e674), 7); break;
        case 0x7a6e0: /* AA0003F5 mov x21, x0 */
            move(h, 21, 0); break;
        case 0x7a6e4: /* F9455AC8 ldr x8, [x22, #ab0] */
            set(h, 8, read_value(h, reg(h, 22) + 0xab0, 8)); break;
        case 0x7a6e8: /* B9412117 ldr w23, [x8, #120] */
            set(h, 23, read_value(h, reg(h, 8) + 0x120, 4)); break;
        case 0x7a6ec: /* A9401664 ldp x4, x5, [x19] */
            load_pair(h, reg(h, 19), 4, 5); break;
        case 0x7a6f0: /* 10C6D581 adr x1, #81a0 */
            set(h, 1, S(81a0)); break;
        case 0x7a6f4: /* D503201F nop */ break;
        case 0x7a6f8: /* 910063E2 add x2, sp, #18 */
            set(h, 2, reg(h, 31) + 0x18); break;
        case 0x7a6fc: /* 910093E3 add x3, sp, #24 */
            set(h, 3, reg(h, 31) + 0x24); break;
        case 0x7a700: /* AA1403E0 mov x0, x20 */
            move(h, 0, 20); break;
        case 0x7a704: /* 97FFDFE7 bl #726a0 */
            property(h); break;
        case 0x7a708: /* 7100041F cmp w0, #1 */
            compare32(h, reg(h, 0), 1); break;
        case 0x7a70c: /* 1A9F07E8 cset w8, ne */
            set(h, 8, unequal(h)); break;
        case 0x7a710: /* D0FFFEE9 adrp x9, #58000 */
            set(h, 9, (h->pc & ~UINT64_C(0xfff)) - 0x22000); break;
        case 0x7a714: /* 3926A128 strb w8, [x9, #9a8] */
            write_value(h, reg(h, 9) + 0x9a8, 1, reg(h, 8)); break;
        case 0x7a718: /* D34EFEE1 lsr x1, x23, #e */
            set(h, 1, reg(h, 23) >> 14); break;
        case 0x7a71c: /* AA1503E0 mov x0, x21 */
            move(h, 0, 21); break;
        case 0x7a720: /* 52800002 mov w2, #0 */
            set(h, 2, 0); break;
        case 0x7a724: /* 94004C75 bl #8d8f8 */
            pending(h, S(8d8f8), 7); break;
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_sart_parse_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_io_ranges_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (!input) {
        memset(out, 0, sizeof(*out));
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    *out = *input;
    H h = {.bus = bus, .base = base, .pc = entry, .boundary = boundary,
           .state = out, .result = result};
    execute(&h);
    return (int)result->status;
}
