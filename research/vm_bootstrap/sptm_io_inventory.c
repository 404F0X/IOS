/* T8132 normal boot I/O inventory prefix, from the actual target instructions. */
#include "sptm_io_inventory.h"
#include "sptm_cpu_page_allocate.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, pc, boundary;
    sptm_boot_allocate_state *state;
    sptm_io_inventory_result *result;
    jmp_buf fault;
} Context;
#define S(x) (h->base + UINT64_C(0x##x))

static void halt(Context *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    longjmp(h->fault, 1);
}
static U reg(Context *h, unsigned n) {
    if (!(h->state->known_mask & (UINT64_C(1) << n)))
        halt(h, 5, h->pc, n, 8);
    return h->state->x[n];
}
static U stack(Context *h) {
    if (!h->state->sp_known) halt(h, 5, h->pc, 31, 8);
    return h->state->sp;
}
static void set(Context *h, unsigned n, U value) {
    h->state->x[n] = value;
    h->state->known_mask |= UINT64_C(1) << n;
}
static void move(Context *h, unsigned to, unsigned from) {
    U bit = UINT64_C(1) << to;
    h->state->x[to] = h->state->x[from];
    h->state->known_mask = (h->state->known_mask & ~bit) |
        ((h->state->known_mask >> from & 1) ? bit : 0);
}
static U read_word(Context *h, U address, unsigned width) {
    U value = 0;
    if (!h->bus->read || !h->bus->read(h->bus->opaque, h->pc, address, width, &value))
        halt(h, 1, h->pc, address, width);
    h->result->reads++;
    return width == 4 ? (uint32_t)value : value;
}
static void write_word(Context *h, U address, U value) {
    if (!h->bus->write || !h->bus->write(h->bus->opaque, h->pc, address, 8, value))
        halt(h, 2, h->pc, address, 8);
    h->result->writes++;
}
static void spill_pair(Context *h, U offset, unsigned first, unsigned second) {
    U address = stack(h) + offset;
    write_word(h, address, h->state->x[first]);
    write_word(h, address + 8, h->state->x[second]);
}
static U action(Context *h, unsigned kind, U word, U operand, U modifier) {
    U value = modifier;
    h->result->actions++;
    if (!h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->pc, operand, &value))
        halt(h, 3, h->pc, word, 0);
    return value;
}
static U subtract(Context *h, U a, U b) {
    U value = a - b;
    h->state->nzcv = ((value >> 63) << 3) | (!value ? 4 : 0) |
        (a >= b ? 2 : 0) | (((a ^ b) & (a ^ value)) >> 63);
    h->state->nzcv_known = 1;
    return value;
}
static unsigned flags(Context *h) {
    if (!h->state->nzcv_known) halt(h, 5, h->pc, 32, 0);
    return (unsigned)h->state->nzcv;
}
static void pending(Context *h, U target, unsigned mask) {
    service_table_call *call = &h->result->pending;
    memset(call, 0, sizeof(*call));
    call->pc = h->pc;
    call->target = target;
    call->return_pc = h->pc + 4;
    call->defined_argument_mask = mask;
    memcpy(call->arguments, h->state->x, sizeof(call->arguments));
    set(h, 30, call->return_pc);
    h->pc = target;
}
static int allocation_interior(Context *h) {
    U off = h->boundary - h->base;
    return (off > 0x87334 && off < 0x879b4) ||
           (off >= 0x6b9e0 && off < 0x6bb28) ||
           (off >= 0x6dcbc && off < 0x6dcd8) ||
           (off >= 0x86c4c && off < 0x872b0) ||
           (off >= 0x8c08c && off < 0x8c174);
}
static void allocate(Context *h) {
    U ret = reg(h, 30);
    if (ret != S(89f74) && ret != S(89f84) && ret != S(89ff8))
        halt(h, 4, h->pc, ret, 0);
    if (!h->result->pending.pc) {
        service_table_call *call = &h->result->pending;
        call->pc = ret - 4;
        call->target = S(87334);
        call->return_pc = ret;
        call->defined_argument_mask = 7;
        memcpy(call->arguments, h->state->x, sizeof(call->arguments));
    }
    if (allocation_interior(h)) halt(h, 4, h->pc, h->boundary, 0);
    sptm_boot_allocate_result result;
    sptm_boot_allocate_state next;
    int status = vm_sptm_cpu_page_allocate(h->bus, h->base, h->state, &result, &next);
    *h->state = next;
    h->result->reads += result.reads;
    h->result->writes += result.writes;
    h->result->actions += result.actions;
    h->result->physical = result.physical;
    h->result->virtual_address = result.virtual_address;
    h->result->last_metadata = result.last_metadata;
    h->result->pending = result.pending;
    if (status || !result.returned || result.stop != ret)
        halt(h, status ? (unsigned)status : 4, result.stop, result.missing, result.width);
    memset(&h->result->pending, 0, sizeof(h->result->pending));
    h->result->allocations++;
    h->result->q0_zeroed = 1;
    h->pc = ret;
}

/* The explicit PC switch expresses only this fixed producer, not an ISA
 * decoder. Each arm is one original instruction, including flags and BL LR. */
static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    for (;;) {
        if (h->pc == h->boundary) {
            h->result->stop = h->pc;
            return;
        }
        U next = h->pc + 4;
        switch (h->pc - h->base) {
        case 0x74fb8: {
            U address = reg(h, 21) + 8;
            U first = read_word(h, address, 8), second = read_word(h, address + 8, 8);
            set(h, 0, first); set(h, 1, second);
            break;
        }
        case 0x74fbc: set(h, 2, read_word(h, reg(h, 20) + 0x9a0, 8)); break;
        case 0x74fc0: set(h, 30, next); next = S(89ed8); break;
        case 0x89ed8:
            set(h, 30, action(h, 17, UINT64_C(0xd503237f), reg(h, 30), stack(h)));
            break;
        case 0x89edc: h->state->sp = stack(h) - 0xe0; break;
        case 0x89ee0: spill_pair(h, 0x80, 28, 27); break;
        case 0x89ee4: spill_pair(h, 0x90, 26, 25); break;
        case 0x89ee8: spill_pair(h, 0xa0, 24, 23); break;
        case 0x89eec: spill_pair(h, 0xb0, 22, 21); break;
        case 0x89ef0: spill_pair(h, 0xc0, 20, 19); break;
        case 0x89ef4: spill_pair(h, 0xd0, 29, 30); break;
        case 0x89ef8: set(h, 29, stack(h) + 0xd0); break;
        case 0x89efc: set(h, 24, S(a53f8)); break;
        case 0x89f00: case 0x89f3c: case 0x89f48: case 0x89fd0: break;
        case 0x89f04: case 0x89f0c: case 0x89f84:
            set(h, 8, read_word(h, reg(h, 24), 8)); break;
        case 0x89f08: if (!(reg(h, 8) & 0x200)) next = S(8ad78); break;
        case 0x89f10: if (reg(h, 8) & 0x800) next = S(8ad94); break;
        case 0x89f14: move(h, 28, 1); break;
        case 0x89f18: {
            U value = reg(h, 1) & 0x3fff;
            h->state->nzcv = !value ? 4 : 0;
            h->state->nzcv_known = 1;
            break;
        }
        case 0x89f1c: if (!(flags(h) & 4)) next = S(8adb0); break;
        case 0x89f20: set(h, 8, reg(h, 28) >> 46); break;
        case 0x89f24: if (reg(h, 8)) next = S(8adc8); break;
        case 0x89f28: move(h, 26, 2); break;
        case 0x89f2c: move(h, 25, 0); break;
        case 0x89f30: set(h, 19, 0); break;
        case 0x89f34: set(h, 20, S(59000)); break;
        case 0x89f38: set(h, 22, S(592d8)); break;
        case 0x89f40: set(h, 21, S(a5000)); break;
        case 0x89f44: set(h, 23, S(a5a68)); break;
        case 0x89f4c: next = S(89f64); break;
        case 0x89f50:
            (void)reg(h, 0); pending(h, S(8d558), 1); next = h->pc; break;
        case 0x89f54:
            write_word(h, reg(h, 22) + (reg(h, 19) << 3), reg(h, 0));
            h->result->rows++;
            break;
        case 0x89f58: set(h, 19, reg(h, 19) + 1); break;
        case 0x89f5c: (void)subtract(h, reg(h, 19), 10); break;
        case 0x89f60: if (flags(h) & 4) next = S(89fe8); break;
        case 0x89f64: case 0x89f68: case 0x89f78: case 0x89fec:
            set(h, (h->pc == S(89f64)) ? 0 : 1, 1); break;
        case 0x89f6c: case 0x89f7c: case 0x89ff0: set(h, 2, 2); break;
        case 0x89f70: case 0x89f80: case 0x89ff4:
            for (unsigned i = 0; i < 3; i++) (void)reg(h, i);
            pending(h, S(87334), 7); next = h->pc; break;
        case 0x87334: allocate(h); next = h->pc; break;
        case 0x89f74: set(h, 0, 0x23); break;
        case 0x89f88: if (!(reg(h, 8) & 0x100)) next = S(89fd0); break;
        case 0x89f8c: set(h, 8, read_word(h, reg(h, 21) + 0xa58, 4)); break;
        case 0x89f90: if (!reg(h, 8)) next = S(89f50); break;
        case 0x89f94: move(h, 9, 23); break;
        case 0x89f98: next = S(89fa8); break;
        case 0x89f9c: set(h, 9, reg(h, 9) + 0x18); break;
        case 0x89fa0: set(h, 8, subtract(h, reg(h, 8), 1)); break;
        case 0x89fa4: if (flags(h) & 4) next = S(89f50); break;
        case 0x89fa8: set(h, 11, read_word(h, reg(h, 9) - 8, 8)); break;
        case 0x89fac: set(h, 10, subtract(h, reg(h, 0), reg(h, 11))); break;
        case 0x89fb0: if (!(flags(h) & 2)) next = S(89f9c); break;
        case 0x89fb4: set(h, 12, read_word(h, reg(h, 9) + 8, 4)); break;
        case 0x89fb8: set(h, 11, reg(h, 11) + (reg(h, 12) << 14)); break;
        case 0x89fbc: (void)subtract(h, reg(h, 11), reg(h, 0)); break;
        case 0x89fc0: if ((flags(h) & 6) != 2) next = S(89f9c); break;
        case 0x89fc4: set(h, 8, read_word(h, reg(h, 9), 8)); break;
        case 0x89fc8: set(h, 0, reg(h, 10) + reg(h, 8)); break;
        case 0x89fcc: next = S(89f54); break;
        case 0x89fd4: set(h, 8, read_word(h, S(5bb40), 8)); break;
        case 0x89fd8: set(h, 9, read_word(h, reg(h, 20) + 0x220, 8)); break;
        case 0x89fdc: set(h, 8, reg(h, 0) - reg(h, 8)); break;
        case 0x89fe0: set(h, 0, reg(h, 8) + reg(h, 9)); break;
        case 0x89fe4: next = S(89f54); break;
        case 0x89fe8: set(h, 0, 1); break;
        case 0x89ff8: set(h, 23, S(58000)); break;
        case 0x89ffc: set(h, 22, read_word(h, reg(h, 23) + 0x9a0, 8)); break;
        case 0x8a000: if (!reg(h, 22)) next = S(8ade0); break;
        case 0x8a004: write_word(h, reg(h, 29) - 0x58, 0); break;
        default: halt(h, 4, h->pc, h->pc, 0);
        }
        h->pc = next;
    }
}

int vm_sptm_io_inventory(const mapper_bus *bus, U base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_io_inventory_result *result, sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (!input || !bus) {
        if (input) *out = *input; else memset(out, 0, sizeof(*out));
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    *out = *input;
    Context context = {.bus = bus, .base = base, .pc = entry,
        .boundary = boundary ? boundary : base + UINT64_C(0x8a004),
        .state = out, .result = result};
    execute(&context);
    return (int)result->status;
}
