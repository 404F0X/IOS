/* Fixed T8132 normal first-owner path; offsets bind to fileoff=offset-0x4000. */
#include "sptm_io_owner.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    sptm_boot_allocate_state *state;
    sptm_entry_slot_cpu_map_result *result;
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
        return;
    }
    h->state->x[n] = value;
    h->state->known_mask |= BIT(n);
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
static void spill_pair(Context *h, U offset, unsigned first, unsigned second) {
    U address = reg(h, 31) + offset;
    write_word(h, address, 8, h->state->x[first]);
    write_word(h, address + 8, 8, h->state->x[second]);
}
static U action(Context *h, unsigned kind, U word, U operand, U modifier) {
    U value = modifier;
    h->result->actions++;
    if (!h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->pc, operand, &value))
        halt(h, 3, h->pc, word, 0);
    return value;
}
static void compare(Context *h, U a, U b) {
    U value = a - b;
    h->state->nzcv = ((value >> 63) << 3) | (!value ? 4 : 0) |
        (a >= b ? 2 : 0) | (((a ^ b) & (a ^ value)) >> 63);
    h->state->nzcv_known = 1;
}
static unsigned carry(Context *h) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 0);
    return (unsigned)(h->state->nzcv >> 1) & 1;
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
        case 0x8a3e0: set(h, 8, read_word(h, reg(h, 24), 8)); break;
        case 0x8a3e4: if ((uint32_t)reg(h, 8) & 0x80) next = S(8acd8); break;
        case 0x8a3e8: set(h, 1, S(5b5d0)); break;
        case 0x8a3ec: break;
        case 0x8a3f0: set(h, 0, 1); break;
        case 0x8a3f4: set(h, 30, next); next = S(8e4c0); break;
        case 0x8e4c0: case 0x8d674:
            set(h, 30, action(h, 17, UINT64_C(0xd503237f), reg(h, 30), reg(h, 31)));
            break;
        case 0x8e4c4: set(h, 31, reg(h, 31) - 0x60); break;
        case 0x8e4c8: spill_pair(h, 0x10, 26, 25); break;
        case 0x8e4cc: spill_pair(h, 0x20, 24, 23); break;
        case 0x8e4d0: spill_pair(h, 0x30, 22, 21); break;
        case 0x8e4d4: spill_pair(h, 0x40, 20, 19); break;
        case 0x8e4d8: spill_pair(h, 0x50, 29, 30); break;
        case 0x8e4dc: set(h, 29, reg(h, 31) + 0x50); break;
        case 0x8e4e0: set(h, 22, S(a53f8)); break;
        case 0x8e4e4: case 0x8e500: case 0x8d690: break;
        case 0x8e4e8: case 0x8e518:
            set(h, 8, read_word(h, reg(h, 22), 8));
            break;
        case 0x8e4ec: case 0x8e51c:
            if ((uint32_t)reg(h, 8) & 0x80) next = S(8e600);
            break;
        case 0x8e4f0: move(h, 20, 1, 64); break;
        case 0x8e4f4: move(h, 19, 0, 64); break;
        case 0x8e4f8: move(h, 21, 0, 32); break;
        case 0x8e4fc: set(h, 25, S(593e8)); break;
        case 0x8e504: set(h, 24, reg(h, 25) + (reg(h, 21) << 5)); break;
        case 0x8e508: set(h, 8, 1); break;
        case 0x8e50c: write_word(h, reg(h, 24), 1, (uint32_t)reg(h, 8)); break;
        case 0x8e510: move(h, 23, 24, 64); break;
        case 0x8e514: {
            U address = reg(h, 23) + 8;
            write_word(h, address, 8, reg(h, 1));
            set(h, 23, address);
            break;
        }
        case 0x8e520: case 0x8d6a0:
            set(h, 8, action(h, 12, UINT64_C(0xd53ef808), UINT64_C(0xd53ef808), 0));
            break;
        case 0x8e524: if (!reg(h, 8)) next = S(8e61c); break;
        case 0x8e528: case 0x8d6a8:
            set(h, 8, action(h, 12, UINT64_C(0xd53efb28), UINT64_C(0xd53efb28), 0));
            break;
        case 0x8e52c: set(h, 9, reg(h, 21) + 1); break;
        case 0x8e530: write_word(h, reg(h, 8) + 0x418, 8, reg(h, 9)); break;
        case 0x8e534: set(h, 8, read_word(h, reg(h, 20) + 0x38, 2)); break;
        case 0x8e538: set(h, 9, read_word(h, reg(h, 20) + 0x40, 4)); break;
        case 0x8e53c: set(h, 10, 0x3fff); break;
        case 0x8e540:
            set(h, 8, (uint32_t)((uint32_t)reg(h, 9) * (uint32_t)reg(h, 8) +
                                 (uint32_t)reg(h, 10)));
            break;
        case 0x8e544: set(h, 0, (uint32_t)reg(h, 8) >> 14); break;
        case 0x8e548: set(h, 30, next); next = S(8d674); break;
        case 0x8d678: set(h, 31, reg(h, 31) - 0x40); break;
        case 0x8d67c: spill_pair(h, 0x10, 22, 21); break;
        case 0x8d680: spill_pair(h, 0x20, 20, 19); break;
        case 0x8d684: spill_pair(h, 0x30, 29, 30); break;
        case 0x8d688: set(h, 29, reg(h, 31) + 0x30); break;
        case 0x8d68c: set(h, 20, S(a53f8)); break;
        case 0x8d694: set(h, 8, read_word(h, reg(h, 20), 8)); break;
        case 0x8d698: if ((uint32_t)reg(h, 8) & 0x80) next = S(8d78c); break;
        case 0x8d69c: move(h, 19, 0, 64); break;
        case 0x8d6a4: if (!reg(h, 8)) next = S(8d7a8); break;
        case 0x8d6ac: set(h, 21, read_word(h, reg(h, 8) + 0x418, 8)); break;
        case 0x8d6b0: set(h, 8, reg(h, 21) - 1); break;
        case 0x8d6b4: compare(h, reg(h, 8), 7); break;
        case 0x8d6b8: if (carry(h)) next = S(8d7b0); break;
        case 0x8d6bc: set(h, 0, 0xa); break;
        case 0x8d6c0: move(h, 1, 19, 64); break;
        case 0x8d6c4: set(h, 2, 2); break;
        case 0x8d6c8: set(h, 30, next); next = S(87334); break;
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_io_owner_reference(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_entry_slot_cpu_map_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (!input || !bus) {
        if (input) *out = *input; else memset(out, 0, sizeof(*out));
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    *out = *input;
    if (entry != base + UINT64_C(0x8a3e0) &&
        entry != base + UINT64_C(0x8e4c0) &&
        entry != base + UINT64_C(0x8d674) &&
        entry != base + UINT64_C(0x8e520)) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    Context context = {.bus = bus, .base = base, .pc = entry,
        .boundary = boundary ? boundary : base + UINT64_C(0x87334),
        .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}
