/* Fixed T8132 startup instructions: publish physical page owners, look up
 * their mapped VA, return on the existing signed stack and prepare init().
 * Neither a saved output nor a decoded instruction stream drives this C.
 */
#include "sptm_io_owner_publish.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    U saved_known;
    unsigned caller_return;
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
    if (h->caller_return) {
        U mask = (UINT64_C(1) << first) | (UINT64_C(1) << second);
        h->state->known_mask = (h->state->known_mask & ~mask) | (h->saved_known & mask);
    }
}
static U subtract(H *h, U a, U b) {
    U value = a - b;
    h->state->nzcv = (value >> 63 ? 8 : 0) | (!value ? 4 : 0) |
        (a >= b ? 2 : 0) | (((a ^ b) & (a ^ value)) >> 63 ? 1 : 0);
    h->state->nzcv_known = 1;
    return value;
}
enum { EQ, NE, LO, LS };
static unsigned condition(H *h, unsigned code) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 4);
    U f = h->state->nzcv;
    switch (code) {
    case EQ: return (f & 4) != 0;
    case NE: return (f & 4) == 0;
    case LO: return (f & 2) == 0;
    default: return (f & 2) == 0 || (f & 4) != 0;
    }
}
static unsigned implemented(U offset) {
    return !(offset & 3) &&
        ((offset >= 0x8d6cc && offset <= 0x8d770) ||
         (offset >= 0x8d7c8 && offset <= 0x8d7dc) ||
         (offset >= 0x8e54c && offset <= 0x8e56c));
}

/* H, state and result live outside this setjmp function. */
static void execute(H *h) {
    if (setjmp(h->fault)) return;
    if (!implemented(h->pc - h->base)) halt(h, 4, h->pc, h->pc, 0);
    if (!h->caller_return && !implemented(h->boundary - h->base))
        halt(h, 4, h->pc, h->boundary, 0);
    for (;;) {
        if (h->pc == h->boundary || h->pc == S(8e56c)) {
            h->result->stop = h->pc;
            return;
        }
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x8d6cc: /* D0FFFE68 adrp x8, #5b000 */
            set(h, 8, (h->pc & ~UINT64_C(0xfff)) - 0x32000); break;
        case 0x8d6d0: /* F945A10A ldr x10, [x8, #b40] */
            set(h, 10, read_value(h, reg(h, 8) + 0xb40, 8)); break;
        case 0x8d6d4: /* CB0A0009 sub x9, x0, x10 */
            set(h, 9, reg(h, 0) - reg(h, 10)); break;
        case 0x8d6d8: /* 34000193 cbz w19, #8d708 */
            if (!(uint32_t)reg(h, 19)) next = S(8d708);
            break;
        case 0x8d6dc: /* 510006AA sub w10, w21, #1 */
            set(h, 10, (uint32_t)(reg(h, 21) - 1)); break;
        case 0x8d6e0: /* D34EFD2B lsr x11, x9, #e */
            set(h, 11, reg(h, 9) >> 14); break;
        case 0x8d6e4: /* 90FFFE6C adrp x12, #59000 */
            set(h, 12, (h->pc & ~UINT64_C(0xfff)) - 0x34000); break;
        case 0x8d6e8: /* 2A1303ED mov w13, w19 */
            set(h, 13, (uint32_t)reg(h, 19)); break;
        case 0x8d6ec: /* F942718E ldr x14, [x12, #4e0] */
            set(h, 14, read_value(h, reg(h, 12) + 0x4e0, 8)); break;
        case 0x8d6f0: /* 8B2B51CE add x14, x14, w11, uxtw #4 */
            set(h, 14, reg(h, 14) + ((U)(uint32_t)reg(h, 11) << 4)); break;
        case 0x8d6f4: /* 390019CA strb w10, [x14, #6] */
            write_value(h, reg(h, 14) + 6, 1, reg(h, 10)); break;
        case 0x8d6f8: /* 9100056B add x11, x11, #1 */
            set(h, 11, reg(h, 11) + 1); break;
        case 0x8d6fc: /* F10005AD subs x13, x13, #1 */
            set(h, 13, subtract(h, reg(h, 13), 1)); break;
        case 0x8d700: /* 54FFFF61 b.ne #8d6ec */
            if (condition(h, NE)) next = S(8d6ec);
            break;
        case 0x8d704: /* F945A10A ldr x10, [x8, #b40] */
            set(h, 10, read_value(h, reg(h, 8) + 0xb40, 8)); break;
        case 0x8d708: /* 92727D29 and x9, x9, #3fffffffc000 */
            set(h, 9, reg(h, 9) & UINT64_C(0x3fffffffc000)); break;
        case 0x8d70c: /* 8B090140 add x0, x10, x9 */
            set(h, 0, reg(h, 10) + reg(h, 9)); break;
        case 0x8d710: /* F8BFC289 ldapr x9, [x20] */
            set(h, 9, read_value(h, reg(h, 20), 8)); break;
        case 0x8d714: /* 364005A9 tbz w9, #8, #8d7c8 */
            if (!(reg(h, 9) & 0x100)) next = S(8d7c8);
            break;
        case 0x8d718: /* D503201F nop */ break;
        case 0x8d71c: /* 180C19E8 ldr w8, #a5a58 */
            set(h, 8, read_value(h, S(a5a58), 4)); break;
        case 0x8d720: /* 340002A8 cbz w8, #8d774 */
            if (!(uint32_t)reg(h, 8)) next = S(8d774);
            break;
        case 0x8d724: /* 100C1A29 adr x9, #a5a68 */
            set(h, 9, S(a5a68)); break;
        case 0x8d728: /* D503201F nop */ break;
        case 0x8d72c: /* 14000004 b #8d73c */
            next = S(8d73c); break;
        case 0x8d730: /* 91006129 add x9, x9, #18 */
            set(h, 9, reg(h, 9) + 0x18); break;
        case 0x8d734: /* F1000508 subs x8, x8, #1 */
            set(h, 8, subtract(h, reg(h, 8), 1)); break;
        case 0x8d738: /* 540001E0 b.eq #8d774 */
            if (condition(h, EQ)) next = S(8d774);
            break;
        case 0x8d73c: /* F85F812B ldur x11, [x9, #-8] */
            set(h, 11, read_value(h, reg(h, 9) - 8, 8)); break;
        case 0x8d740: /* EB0B000A subs x10, x0, x11 */
            set(h, 10, subtract(h, reg(h, 0), reg(h, 11))); break;
        case 0x8d744: /* 54FFFF63 b.lo #8d730 */
            if (condition(h, LO)) next = S(8d730);
            break;
        case 0x8d748: /* B940092C ldr w12, [x9, #8] */
            set(h, 12, read_value(h, reg(h, 9) + 8, 4)); break;
        case 0x8d74c: /* 8B0C396B add x11, x11, x12, lsl #14 */
            set(h, 11, reg(h, 11) + (reg(h, 12) << 14)); break;
        case 0x8d750: /* EB00017F cmp x11, x0 */
            (void)subtract(h, reg(h, 11), reg(h, 0)); break;
        case 0x8d754: /* 54FFFEE9 b.ls #8d730 */
            if (condition(h, LS)) next = S(8d730);
            break;
        case 0x8d758: /* F9400128 ldr x8, [x9] */
            set(h, 8, read_value(h, reg(h, 9), 8)); break;
        case 0x8d75c: /* 8B080140 add x0, x10, x8 */
            set(h, 0, reg(h, 10) + reg(h, 8)); break;
        case 0x8d760: /* A9437BFD ldp x29, x30, [sp, #30] */
            load_pair(h, reg(h, 31) + 0x30, 29, 30); break;
        case 0x8d764: /* A9424FF4 ldp x20, x19, [sp, #20] */
            load_pair(h, reg(h, 31) + 0x20, 20, 19); break;
        case 0x8d768: /* A94157F6 ldp x22, x21, [sp, #10] */
            load_pair(h, reg(h, 31) + 0x10, 22, 21); break;
        case 0x8d76c: /* 910103FF add sp, sp, #40 */
            h->state->sp = reg(h, 31) + 0x40; break;
        case 0x8d770: { /* D65F0FFF retab */
            U value = reg(h, 31), operand = reg(h, 30);
            h->result->actions++;
            if (!h->bus || !h->bus->action ||
                !h->bus->action(h->bus->opaque, 18, h->pc, operand, &value))
                halt(h, 3, h->pc, UINT64_C(0xd65f0fff), 0);
            next = value;
            if (next != (h->caller_return ? h->boundary : S(8e54c)))
                halt(h, 4, next, next, 0);
            break;
        }
        case 0x8d7c8: /* F945A108 ldr x8, [x8, #b40] */
            set(h, 8, read_value(h, reg(h, 8) + 0xb40, 8)); break;
        case 0x8d7cc: /* D503201F nop */ break;
        case 0x8d7d0: /* 58E5D289 ldr x9, #59220 */
            set(h, 9, read_value(h, S(59220), 8)); break;
        case 0x8d7d4: /* CB080008 sub x8, x0, x8 */
            set(h, 8, reg(h, 0) - reg(h, 8)); break;
        case 0x8d7d8: /* 8B090100 add x0, x8, x9 */
            set(h, 0, reg(h, 8) + reg(h, 9)); break;
        case 0x8d7dc: /* 17FFFFE1 b #8d760 */
            next = S(8d760); break;
        case 0x8e54c: /* 8B151728 add x8, x25, x21, lsl #5 */
            set(h, 8, reg(h, 25) + (reg(h, 21) << 5)); break;
        case 0x8e550: /* F9000900 str x0, [x8, #10] */
            write_value(h, reg(h, 8) + 0x10, 8, reg(h, 0)); break;
        case 0x8e554: /* 7900311F strh wzr, [x8, #18] */
            write_value(h, reg(h, 8) + 0x18, 2, 0); break;
        case 0x8e558: /* 39400308 ldrb w8, [x24] */
            set(h, 8, read_value(h, reg(h, 24), 1)); break;
        case 0x8e55c: /* 34000648 cbz w8, #8e624 */
            if (!(uint32_t)reg(h, 8)) next = S(8e624);
            break;
        case 0x8e560: /* F94002E8 ldr x8, [x23] */
            set(h, 8, read_value(h, reg(h, 23), 8)); break;
        case 0x8e564: /* F9400508 ldr x8, [x8, #8] */
            set(h, 8, read_value(h, reg(h, 8) + 8, 8)); break;
        case 0x8e568: /* D294A3F1 mov x17, #a51f */
            set(h, 17, 0xa51f); break;
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_io_owner_publish_reference(const mapper_bus *bus, U base, U entry,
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
           .boundary = boundary ? boundary : base + UINT64_C(0x8e56c),
           .state = out, .result = result};
    execute(&h);
    return (int)result->status;
}

int vm_sptm_io_owner_pages_return_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, U caller_return, U saved_known_mask,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input; else memset(out, 0, sizeof(*out));
    if (!input || !bus) {
        result->status = 4;
        result->stop = result->missing = base + UINT64_C(0x8d6cc);
        return 4;
    }
    H h = {.bus = bus, .base = base, .pc = base + UINT64_C(0x8d6cc),
           .boundary = caller_return, .saved_known = saved_known_mask,
           .caller_return = 1, .state = out, .result = result};
    execute(&h);
    return (int)result->status;
}
