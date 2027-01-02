/* Fixed normal DT/ranges translation from the T8132 target words. */
#include "sptm_sart_translate.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, return_pc, entry_sp, saved_known;
    sptm_boot_allocate_state *state;
    sptm_io_ranges_result *result;
    jmp_buf fault;
} Context;
#define S(off) (h->base + UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1) << (n))

static void halt(Context *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    longjmp(h->fault, 1);
}
static U reg(Context *h, unsigned n) {
    if (n == 31) {
        if (!h->state->sp_known) halt(h, 5, h->pc, 31, 8);
        return h->state->sp;
    }
    if (!(h->state->known_mask & BIT(n))) halt(h, 5, h->pc, n, 8);
    return h->state->x[n];
}
static void set(Context *h, unsigned n, U value) {
    if (n == 31) {
        h->state->sp = value;
        h->state->sp_known = 1;
    } else {
        h->state->x[n] = value;
        h->state->known_mask |= BIT(n);
    }
}
static void move(Context *h, unsigned to, unsigned from, unsigned bits) {
    U value = h->state->x[from];
    unsigned known = (unsigned)(h->state->known_mask >> from & 1);
    set(h, to, bits == 32 ? (uint32_t)value : value);
    if (!known) h->state->known_mask &= ~BIT(to);
}
static U read_word(Context *h, U address, unsigned width) {
    U value = 0;
    if (!h->bus->read ||
        !h->bus->read(h->bus->opaque, h->pc, address, width, &value))
        halt(h, 1, h->pc, address, width);
    h->result->reads++;
    return width < 8 ? value & (BIT(width * 8) - 1) : value;
}
static void write_word(Context *h, U address, unsigned width, U value) {
    if (width < 8) value &= BIT(width * 8) - 1;
    if (!h->bus->write ||
        !h->bus->write(h->bus->opaque, h->pc, address, width, value))
        halt(h, 2, h->pc, address, width);
    h->result->writes++;
}
static void spill_pair(Context *h, U offset, unsigned a, unsigned b) {
    U address = reg(h, 31) + offset;
    write_word(h, address, 8, h->state->x[a]);
    write_word(h, address + 8, 8, h->state->x[b]);
}
static void load_pair(Context *h, U address, unsigned a, unsigned b, unsigned restore) {
    U first = read_word(h, address, 8), second = read_word(h, address + 8, 8);
    set(h, a, first);
    set(h, b, second);
    if (restore) {
        U mask = BIT(a) | BIT(b);
        h->state->known_mask = (h->state->known_mask & ~mask) | (h->saved_known & mask);
    }
}
static U action(Context *h, unsigned kind, U word, U operand, U modifier) {
    U value = modifier;
    h->result->actions++;
    if (!h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->pc, operand, &value))
        halt(h, 3, h->pc, word, 0);
    return value;
}
static U subtract(Context *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX;
    a &= mask;
    b &= mask;
    U value = (a - b) & mask;
    h->state->nzcv = (((value >> (bits - 1)) & 1) << 3) |
        (!value ? 4 : 0) | (a >= b ? 2 : 0) |
        (((a ^ b) & (a ^ value)) >> (bits - 1) & 1);
    h->state->nzcv_known = 1;
    return value;
}
static U add(Context *h, U a, U b) {
    U value = a + b;
    h->state->nzcv = ((value >> 63) << 3) | (!value ? 4 : 0) |
        (value < a ? 2 : 0) | ((~(a ^ b) & (a ^ value)) >> 63);
    h->state->nzcv_known = 1;
    return value;
}
static unsigned condition(Context *h, unsigned code) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 0);
    unsigned flags = (unsigned)h->state->nzcv;
    switch (code) {
    case 1: return !(flags & 4); /* NE */
    case 2: return (flags >> 1) & 1; /* HS */
    case 3: return !(flags & 2); /* LO */
    case 9: return (flags & 6) != 2; /* LS */
    default: halt(h, 4, h->pc, code, 0); return 0;
    }
}
static void helper(Context *h, unsigned lookup) {
    U expected = h->pc + 4;
    set(h, 30, expected);
    sptm_io_ranges_result child;
    sptm_boot_allocate_state state;
    if (lookup)
        vm_sptm_io_lookup_state_reference(h->bus, h->base, h->state, &child, &state);
    else
        vm_sptm_io_property_state_reference(h->bus, h->base, h->state, &child, &state);
    *h->state = state;
    h->result->reads += child.reads;
    h->result->writes += child.writes;
    h->result->actions += child.actions;
    if (child.status || !child.returned || child.stop != expected) {
        h->result->pending = child.pending;
        h->result->value = child.value;
        halt(h, child.status ? child.status : 4, child.stop, child.missing, child.width);
    }
}
static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    for (;;) {
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x8e674: {
            U lr = reg(h, 30), sp = reg(h, 31);
            U signed_lr = action(h, 17, UINT64_C(0xd503237f), lr, sp);
            h->return_pc = lr;
            h->entry_sp = sp;
            set(h, 30, signed_lr);
            h->saved_known = h->state->known_mask;
            break;
        }
        case 0x8e678: set(h, 31, reg(h, 31) - 0x80); break;
        case 0x8e67c: spill_pair(h, 0x50, 22, 21); break;
        case 0x8e680: spill_pair(h, 0x60, 20, 19); break;
        case 0x8e684: spill_pair(h, 0x70, 29, 30); break;
        case 0x8e688: set(h, 29, reg(h, 31) + 0x70); break;
        case 0x8e68c: move(h, 22, 2, 64); break;
        case 0x8e690: move(h, 19, 1, 64); break;
        case 0x8e694: move(h, 20, 0, 64); break;
        case 0x8e698: write_word(h, reg(h, 29) - 0x28, 8, 0); break;
        case 0x8e69c: {
            U address = reg(h, 31) + 0x30;
            write_word(h, address, 8, 0);
            write_word(h, address + 8, 8, 0);
            break;
        }
        case 0x8e6a0: set(h, 2, S(e1aa)); break;
        case 0x8e6a4: case 0x8e6c4: case 0x8e6f4:
        case 0x8e72c: case 0x8e770: break;
        case 0x8e6a8: set(h, 3, reg(h, 31) + 0x38); break;
        case 0x8e6ac: set(h, 1, 0); break;
        case 0x8e6b0: case 0x8e6d4: helper(h, 1); break;
        case 0x8e6b4: case 0x8e6d8: case 0x8e70c:
        case 0x8e740: case 0x8e780: (void)subtract(h, reg(h, 0), 1, 32); break;
        case 0x8e6b8: if (condition(h, 1)) next = S(8e86c); break;
        case 0x8e6bc: set(h, 21, read_word(h, reg(h, 31) + 0x38, 8)); break;
        case 0x8e6c0: set(h, 2, S(e1e9)); break;
        case 0x8e6c8: set(h, 3, reg(h, 31) + 0x30); break;
        case 0x8e6cc: move(h, 0, 20, 64); break;
        case 0x8e6d0: move(h, 1, 21, 64); break;
        case 0x8e6dc: if (condition(h, 1)) next = S(8e884); break;
        case 0x8e6e0: set(h, 8, reg(h, 22) - 1); break;
        case 0x8e6e4: set(h, 22, add(h, reg(h, 19), reg(h, 8))); break;
        case 0x8e6e8: if (condition(h, 2)) next = S(8e89c); break;
        case 0x8e6ec: case 0x8e724: case 0x8e768:
            load_pair(h, reg(h, 20), 4, 5, 0); break;
        case 0x8e6f0: set(h, 1, S(e263)); break;
        case 0x8e6f8: case 0x8e730: set(h, 2, reg(h, 29) - 0x28); break;
        case 0x8e6fc: case 0x8e734: set(h, 3, reg(h, 29) - 0x2c); break;
        case 0x8e700: case 0x8e738: move(h, 0, 21, 64); break;
        case 0x8e704: case 0x8e73c: case 0x8e77c: helper(h, 0); break;
        case 0x8e708: case 0x8e748:
            set(h, 8, read_word(h, reg(h, 29) - 0x28, 8)); break;
        case 0x8e710: if (condition(h, 1)) next = S(8e8b8); break;
        case 0x8e714: if (!reg(h, 8)) next = S(8e8b8); break;
        case 0x8e718: set(h, 9, read_word(h, reg(h, 8), 4)); break;
        case 0x8e71c: (void)subtract(h, reg(h, 9), 2, 32); break;
        case 0x8e720: if (condition(h, 1)) next = S(8e8fc); break;
        case 0x8e728: set(h, 1, S(e2f7)); break;
        case 0x8e744: if (condition(h, 1)) next = S(8e854); break;
        case 0x8e74c: if (!reg(h, 8)) next = S(8e854); break;
        case 0x8e750: set(h, 8, read_word(h, reg(h, 8), 4)); break;
        case 0x8e754: (void)subtract(h, reg(h, 8), 2, 32); break;
        case 0x8e758: if (condition(h, 1)) next = S(8e854); break;
        case 0x8e75c: write_word(h, reg(h, 31) + 0x28, 8, 0); break;
        case 0x8e760: write_word(h, reg(h, 31) + 0x24, 4, 0); break;
        case 0x8e764: set(h, 0, read_word(h, reg(h, 31) + 0x30, 8)); break;
        case 0x8e76c: set(h, 1, S(e35d)); break;
        case 0x8e774: set(h, 2, reg(h, 31) + 0x28); break;
        case 0x8e778: set(h, 3, reg(h, 31) + 0x24); break;
        case 0x8e784: if (condition(h, 1)) next = S(8e8c4); break;
        case 0x8e788: set(h, 8, read_word(h, reg(h, 31) + 0x28, 8)); break;
        case 0x8e78c: if (!reg(h, 8)) next = S(8e8c4); break;
        case 0x8e790: set(h, 9, read_word(h, reg(h, 31) + 0x24, 4)); break;
        case 0x8e794: (void)subtract(h, reg(h, 9), 0x18, 32); break;
        case 0x8e798: if (condition(h, 3)) next = S(8e8c4); break;
        case 0x8e79c: set(h, 10, 0xaaab); break;
        case 0x8e7a0: set(h, 10, (reg(h, 10) & 0xffff) | UINT64_C(0xaaaa0000)); break;
        case 0x8e7a4: set(h, 10, (U)(uint32_t)reg(h, 9) * (uint32_t)reg(h, 10)); break;
        case 0x8e7a8: set(h, 10, reg(h, 10) >> 0x24); break;
        case 0x8e7ac: set(h, 11, (uint32_t)((uint32_t)reg(h, 10) << 3)); break;
        case 0x8e7b0:
            set(h, 11, (uint32_t)((uint32_t)reg(h, 11) - ((uint32_t)reg(h, 10) << 5))); break;
        case 0x8e7b4: set(h, 9, (uint32_t)(0U - (uint32_t)reg(h, 9))); break;
        case 0x8e7b8: (void)subtract(h, reg(h, 11), reg(h, 9), 32); break;
        case 0x8e7bc: if (condition(h, 1)) next = S(8e8c4); break;
        case 0x8e7c0: move(h, 9, 10, 32); break;
        case 0x8e7c4: set(h, 8, reg(h, 8) + 8); break;
        case 0x8e7c8: set(h, 10, read_word(h, reg(h, 8) - 8, 8)); break;
        case 0x8e7cc: set(h, 11, read_word(h, reg(h, 8) + 8, 8)); break;
        case 0x8e7d0: set(h, 11, reg(h, 11) - 1); break;
        case 0x8e7d4: set(h, 12, add(h, reg(h, 10), reg(h, 11))); break;
        case 0x8e7d8: if (condition(h, 2)) next = S(8e834); break;
        case 0x8e7dc: (void)subtract(h, reg(h, 10), reg(h, 19), 64); break;
        case 0x8e7e0:
            if (condition(h, 9)) (void)subtract(h, reg(h, 22), reg(h, 12), 64);
            else { h->state->nzcv = 2; h->state->nzcv_known = 1; }
            break;
        case 0x8e7e4: if (condition(h, 9)) next = S(8e810); break;
        case 0x8e7e8: set(h, 8, reg(h, 8) + 0x18); break;
        case 0x8e7ec: set(h, 9, subtract(h, reg(h, 9), 1, 64)); break;
        case 0x8e7f0: if (condition(h, 1)) next = S(8e7c8); break;
        case 0x8e810: set(h, 8, read_word(h, reg(h, 8), 8)); break;
        case 0x8e814: set(h, 9, reg(h, 19) - reg(h, 10)); break;
        case 0x8e818: set(h, 0, add(h, reg(h, 9), reg(h, 8))); break;
        case 0x8e81c: if (condition(h, 2)) next = S(8e8dc); break;
        case 0x8e820: load_pair(h, reg(h, 31) + 0x70, 29, 30, 1); break;
        case 0x8e824: load_pair(h, reg(h, 31) + 0x60, 20, 19, 1); break;
        case 0x8e828: load_pair(h, reg(h, 31) + 0x50, 22, 21, 1); break;
        case 0x8e82c: set(h, 31, reg(h, 31) + 0x80); break;
        case 0x8e830: {
            U target = action(h, 18, UINT64_C(0xd65f0fff), reg(h, 30), reg(h, 31));
            if (target != h->return_pc || h->state->sp != h->entry_sp)
                halt(h, 4, target, target, 0);
            h->result->value = reg(h, 0);
            h->result->stop = target;
            h->result->returned = 1;
            return;
        }
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_sart_translate_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input; else memset(out, 0, sizeof(*out));
    if (!bus || !input) {
        result->status = 4;
        result->stop = result->missing = base + UINT64_C(0x8e674);
        return 4;
    }
    Context context = {.bus = bus, .base = base, .pc = base + UINT64_C(0x8e674),
        .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}
