/* Target T8132 offsets use fileoff=offset-0x4000. Ordinary first SART row. */
#include "sptm_io_owner_first.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct { U address; unsigned known; } Spill;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    unsigned record_entry;
    sptm_boot_allocate_state *state;
    sptm_entry_slot_cpu_map_result *result;
    Spill spills[16];
    unsigned spill_count;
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
static void spill(Context *h, U address, unsigned n) {
    unsigned i;
    write_word(h, address, 8, h->state->x[n]);
    for (i = 0; i < h->spill_count; i++)
        if (h->spills[i].address == address) break;
    if (i == h->spill_count) {
        if (i == sizeof(h->spills) / sizeof(h->spills[0]))
            halt(h, 4, h->pc, address, 8);
        h->spill_count++;
    }
    h->spills[i].address = address;
    h->spills[i].known = (unsigned)(h->state->known_mask >> n & 1);
}
static void spill_pair(Context *h, U offset, unsigned a, unsigned b) {
    U address = reg(h, 31) + offset;
    spill(h, address, a);
    spill(h, address + 8, b);
}
static void restore(Context *h, U address, unsigned n) {
    U value = read_word(h, address, 8);
    unsigned i;
    for (i = 0; i < h->spill_count; i++)
        if (h->spills[i].address == address) break;
    if (i == h->spill_count) halt(h, 4, h->pc, address, 8);
    set(h, n, value);
    if (!h->spills[i].known) h->state->known_mask &= ~BIT(n);
}
static void restore_pair(Context *h, U offset, unsigned a, unsigned b) {
    U address = reg(h, 31) + offset;
    restore(h, address, a);
    restore(h, address + 8, b);
}
static U action(Context *h, unsigned kind, U word, U operand, U modifier) {
    U value = modifier;
    h->result->actions++;
    if (!h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->pc, operand, &value))
        halt(h, 3, h->pc, word, 0);
    return value;
}
static void compare(Context *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT64_C(0xffffffff) : UINT64_MAX;
    a &= mask;
    b &= mask;
    U value = (a - b) & mask;
    h->state->nzcv = (((value >> (bits - 1)) & 1) << 3) |
        (!value ? 4 : 0) | (a >= b ? 2 : 0) |
        (((a ^ b) & (a ^ value)) >> (bits - 1) & 1);
    h->state->nzcv_known = 1;
}
static unsigned condition(Context *h, unsigned ls) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 0);
    unsigned c = (unsigned)(h->state->nzcv >> 1) & 1;
    return ls ? (!c || (h->state->nzcv & 4)) : c;
}
static U retab(Context *h, U expected) {
    U target = action(h, 18, UINT64_C(0xd65f0fff), reg(h, 30), reg(h, 31));
    if (target != expected) halt(h, 4, target, target, 0);
    return target;
}

static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    for (;;) {
        if (h->pc == h->boundary) {
            h->result->stop = h->pc;
            return;
        }
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x8e56c: {
            U target = action(h, 23, UINT64_C(0xd73f0911), reg(h, 8), reg(h, 17));
            set(h, 30, next);
            if (target != S(7a5a8)) halt(h, 4, target, target, 0);
            next = target;
            break;
        }
        case 0x7a5a8: case 0x8d7e0: case 0x8dd0c:
            set(h, 30, action(h, 17, UINT64_C(0xd503237f), reg(h, 30), reg(h, 31)));
            break;
        case 0x7a5ac: set(h, 31, reg(h, 31) - 0x80); break;
        case 0x7a5b0: spill_pair(h, 0x40, 24, 23); break;
        case 0x7a5b4: spill_pair(h, 0x50, 22, 21); break;
        case 0x7a5b8: spill_pair(h, 0x60, 20, 19); break;
        case 0x7a5bc: spill_pair(h, 0x70, 29, 30); break;
        case 0x7a5c0: set(h, 29, reg(h, 31) + 0x70); break;
        case 0x7a5c4: set(h, 0, S(7ec8)); break;
        case 0x7a5c8: case 0x7a5e4: case 0x8d7f8:
        case 0x8d830: case 0x8dd48: break;
        case 0x7a5cc: set(h, 30, next); next = S(8d7e0); break;
        case 0x7a5d0: set(h, 30, next); next = S(8dd0c); break;
        case 0x7a5d4: set(h, 22, S(58000)); break;
        case 0x7a5d8: write_word(h, reg(h, 22) + 0xab0, 8, reg(h, 0)); break;
        case 0x7a5dc: write_word(h, reg(h, 0) + 0x132, 1, 0); break;
        case 0x7a5e0: write_word(h, reg(h, 0) + 0x110, 4, 0); break;
        case 0x7a5e8: set(h, 19, read_word(h, S(589a0), 8)); break;
        case 0x7a5ec: if (!reg(h, 19)) next = S(7a80c); break;
        case 0x7a5f0: set(h, 8, read_word(h, reg(h, 19), 8)); break;
        case 0x7a5f4: write_word(h, reg(h, 31) + 0x38, 8, reg(h, 8)); break;
        case 0x7a5f8: set(h, 1, reg(h, 31) + 0x38); break;
        case 0x7a5fc: set(h, 2, reg(h, 31) + 0x30); break;
        case 0x7a600: move(h, 0, 19, 64); break;
        case 0x8d7e4: set(h, 31, reg(h, 31) - 0x30); break;
        case 0x8d7e8: spill_pair(h, 0x10, 20, 19); break;
        case 0x8d7ec: spill_pair(h, 0x20, 29, 30); break;
        case 0x8d7f0: set(h, 29, reg(h, 31) + 0x20); break;
        case 0x8d7f4: set(h, 8, S(a53f8)); break;
        case 0x8d7fc: set(h, 8, read_word(h, reg(h, 8), 8)); break;
        case 0x8d800: if ((uint32_t)reg(h, 8) & 0x80) next = S(8d888); break;
        case 0x8d804: case 0x8dd1c:
            set(h, 8, action(h, 12, UINT64_C(0xd53ef808), UINT64_C(0xd53ef808), 0));
            break;
        case 0x8d808: if (!reg(h, 8)) next = S(8d8a4); break;
        case 0x8d80c: case 0x8dd24:
            set(h, 8, action(h, 12, UINT64_C(0xd53efb28), UINT64_C(0xd53efb28), 0));
            break;
        case 0x8d810: case 0x8dd28:
            set(h, 8, read_word(h, reg(h, 8) + 0x418, 8)); break;
        case 0x8d814: case 0x8dd2c: set(h, 9, reg(h, 8) - 1); break;
        case 0x8d818: case 0x8dd30: compare(h, reg(h, 9), 7, 64); break;
        case 0x8d81c: if (condition(h, 0)) next = S(8d8ac); break;
        case 0x8d820: set(h, 19, (uint32_t)((uint32_t)reg(h, 8) - 1)); break;
        case 0x8d824: set(h, 8, reg(h, 19) & 0xff); break;
        case 0x8d828: case 0x8dd40: set(h, 10, reg(h, 8) << 5); break;
        case 0x8d82c: case 0x8dd44: set(h, 9, S(593e8)); break;
        case 0x8d834: case 0x8dd4c:
            set(h, 10, read_word(h, reg(h, 9) + reg(h, 10), 1)); break;
        case 0x8d838: if (!(uint32_t)reg(h, 10)) next = S(8d8c4); break;
        case 0x8d83c: case 0x8dd54: set(h, 10, reg(h, 9) + (reg(h, 8) << 5)); break;
        case 0x8d840: move(h, 9, 10, 64); break;
        case 0x8d844: {
            U address = reg(h, 9) + 0x18;
            U value = read_word(h, address, 2);
            set(h, 8, value);
            set(h, 9, address);
            break;
        }
        case 0x8d848: set(h, 11, read_word(h, reg(h, 9) - 0x10, 8)); break;
        case 0x8d84c: set(h, 12, read_word(h, reg(h, 11) + 0x38, 2)); break;
        case 0x8d850: compare(h, reg(h, 8), reg(h, 12), 32); break;
        case 0x8d854: if (condition(h, 0)) next = S(8d8d8); break;
        case 0x8d858: set(h, 11, read_word(h, reg(h, 11) + 0x40, 8)); break;
        case 0x8d85c: set(h, 10, read_word(h, reg(h, 10) + 0x10, 8)); break;
        case 0x8d860: set(h, 10, reg(h, 11) * reg(h, 8) + reg(h, 10)); break;
        case 0x8d864: write_word(h, reg(h, 10), 1, (uint32_t)reg(h, 19)); break;
        case 0x8d868: write_word(h, reg(h, 10) + 8, 8, reg(h, 0)); break;
        case 0x8d86c: set(h, 10, (uint32_t)((uint32_t)reg(h, 8) + 1)); break;
        case 0x8d870: write_word(h, reg(h, 9), 2, (uint32_t)reg(h, 10)); break;
        case 0x8d874: move(h, 0, 8, 64); break;
        case 0x8d878: restore_pair(h, 0x20, 29, 30); break;
        case 0x8d87c: restore_pair(h, 0x10, 20, 19); break;
        case 0x8d880: set(h, 31, reg(h, 31) + 0x30); break;
        case 0x8d884: next = retab(h, h->record_entry ? h->boundary : S(7a5d0)); break;
        case 0x8d8a4: case 0x8dd80:
            set(h, 8, action(h, 12, UINT64_C(0xd53cd048), UINT64_C(0xd53cd048), 0));
            break;
        case 0x8d8a8: next = S(8d810); break;
        case 0x8dd10: set(h, 31, reg(h, 31) - 0x60); break;
        case 0x8dd14: spill_pair(h, 0x50, 29, 30); break;
        case 0x8dd18: set(h, 29, reg(h, 31) + 0x50); break;
        case 0x8dd20: if (!reg(h, 8)) next = S(8dd80); break;
        case 0x8dd34: if (condition(h, 0)) next = S(8dd88); break;
        case 0x8dd38: set(h, 8, (uint32_t)((uint32_t)reg(h, 8) - 1)); break;
        case 0x8dd3c: set(h, 8, reg(h, 8) & 0xff); break;
        case 0x8dd50: if (!(uint32_t)reg(h, 10)) next = S(8dda0); break;
        case 0x8dd58: set(h, 9, read_word(h, reg(h, 10) + 0x18, 2)); break;
        case 0x8dd5c: compare(h, reg(h, 9), reg(h, 0), 32); break;
        case 0x8dd60: if (condition(h, 1)) next = S(8ddb0); break;
        case 0x8dd64: {
            U address = reg(h, 10) + 8;
            set(h, 8, read_word(h, address, 8));
            set(h, 9, read_word(h, address + 8, 8));
            break;
        }
        case 0x8dd68: set(h, 8, read_word(h, reg(h, 8) + 0x40, 8)); break;
        case 0x8dd6c: move(h, 10, 0, 32); break;
        case 0x8dd70: set(h, 0, reg(h, 8) * reg(h, 10) + reg(h, 9)); break;
        case 0x8dd74: restore_pair(h, 0x50, 29, 30); break;
        case 0x8dd78: set(h, 31, reg(h, 31) + 0x60); break;
        case 0x8dd7c: next = retab(h, h->record_entry ? h->boundary : S(7a5d4)); break;
        case 0x8dd84: next = S(8dd28); break;
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_io_owner_first_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input; else memset(out, 0, sizeof(*out));
    if (!input || !bus || entry != base + UINT64_C(0x8e56c)) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    Context context = {.bus = bus, .base = base, .pc = entry,
        .boundary = boundary ? boundary : base + UINT64_C(0x7a604),
        .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}

int vm_sptm_io_owner_record_state_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input; else memset(out, 0, sizeof(*out));
    if (!input || !bus ||
        (entry != base + UINT64_C(0x8d7e0) && entry != base + UINT64_C(0x8dd0c))) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    if (!(input->known_mask & BIT(30))) {
        result->status = 5;
        result->stop = entry;
        result->missing = 30;
        result->width = 8;
        return 5;
    }
    Context context = {.bus = bus, .base = base, .pc = entry,
        .boundary = input->x[30], .record_entry = 1,
        .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}
