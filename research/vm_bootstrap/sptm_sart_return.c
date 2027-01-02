/* Fixed T8132 first SART callback return; target offset=fileoff+0x4000. */
#include "sptm_sart_return.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, saved_known;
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
static void restore_pair(Context *h, U offset, unsigned a, unsigned b) {
    U address = reg(h, 31) + offset;
    U first = read_word(h, address, 8), second = read_word(h, address + 8, 8);
    set(h, a, first);
    set(h, b, second);
    U mask = BIT(a) | BIT(b);
    h->state->known_mask = (h->state->known_mask & ~mask) | (h->saved_known & mask);
}
static void add_flags32(Context *h, U a, U b) {
    uint32_t first = (uint32_t)a, second = (uint32_t)b;
    uint32_t value = first + second;
    h->state->nzcv = ((U)(value >> 31) << 3) | (!value ? 4 : 0) |
        (value < first ? 2 : 0) | ((~(first ^ second) & (first ^ value)) >> 31);
    h->state->nzcv_known = 1;
}
static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    for (;;) {
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x7a728: set(h, 8, read_word(h, reg(h, 22) + 0xab0, 8)); break;
        case 0x7a72c: write_word(h, reg(h, 8) + 0x118, 8, reg(h, 0)); break;
        case 0x7a730: set(h, 9, read_word(h, reg(h, 8) + 0x114, 4)); break;
        case 0x7a734: set(h, 10, (uint32_t)((uint32_t)reg(h, 9) - 4)); break;
        case 0x7a738: add_flags32(h, reg(h, 10), 4); break;
        case 0x7a73c:
            if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 0);
            if ((h->state->nzcv & 6) != 2) next = S(7a7f4);
            break;
        case 0x7a740: set(h, 10, S(fb88)); break;
        case 0x7a744: break;
        case 0x7a748: set(h, 9, (uint32_t)((uint32_t)reg(h, 9) - 1)); break;
        case 0x7a74c: set(h, 11, 0x28); break;
        case 0x7a750:
            set(h, 9, (U)(uint32_t)reg(h, 9) * (uint32_t)reg(h, 11) + reg(h, 10));
            break;
        case 0x7a754: write_word(h, reg(h, 8) + 0x128, 8, reg(h, 9)); break;
        case 0x7a758: write_word(h, reg(h, 8) + 0x130, 2, 0); break;
        case 0x7a75c: set(h, 0, 0); break;
        case 0x7a760: restore_pair(h, 0x70, 29, 30); break;
        case 0x7a764: restore_pair(h, 0x60, 20, 19); break;
        case 0x7a768: restore_pair(h, 0x50, 22, 21); break;
        case 0x7a76c: restore_pair(h, 0x40, 24, 23); break;
        case 0x7a770: set(h, 31, reg(h, 31) + 0x80); break;
        case 0x7a774: {
            U lr = reg(h, 30), target = reg(h, 31);
            h->result->actions++;
            if (!h->bus->action || !h->bus->action(h->bus->opaque, 18, h->pc, lr, &target))
                halt(h, 3, h->pc, UINT64_C(0xd65f0fff), 0);
            if (target != S(8e570)) halt(h, 4, target, target, 0);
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

int vm_sptm_sart_return_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, U saved_known_mask,
    sptm_io_ranges_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input; else memset(out, 0, sizeof(*out));
    if (!bus || !input) {
        result->status = 4;
        result->stop = result->missing = base + UINT64_C(0x7a728);
        return 4;
    }
    Context context = {.bus = bus, .base = base, .pc = base + UINT64_C(0x7a728),
        .saved_known = saved_known_mask, .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}
