/* Ordinary 21G93 pmap-data allocation and libsptm physical translation.
 * Source algorithm: public XNU arm64/sptm/pmap/pmap_data.c:276..395.
 * Exact register, memory and flag effects follow the archived KC words. */
#include "pmap_bootstrap_phystokv.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))

typedef struct {
    const pmap_bootstrap_dt_bus *bus;
    pmap_bootstrap_phystokv_result *result;
    pmap_bootstrap_dt_state state;
    jmp_buf fault;
} Context;

static void stop(Context *h, unsigned status, U pc, U address, U bytes) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = address;
    h->result->width = bytes;
    longjmp(h->fault, 1);
}

static U reg(Context *h, unsigned index, U pc) {
    if (h->state.origin[index] || !(h->state.cpu.known_mask >> index & 1))
        stop(h, 5, pc, index, 8);
    return h->state.cpu.x[index];
}

static void set(Context *h, unsigned index, U value) {
    h->state.cpu.x[index] = value;
    h->state.cpu.known_mask |= UINT64_C(1) << index;
    h->state.origin[index] = 0;
}

static U read_typed(Context *h, U pc, U address, unsigned bytes, U *origin) {
    U value = 0;
    *origin = 0;
    if (!h->bus || !h->bus->read ||
        !h->bus->read(h->bus->opaque, pc, address, bytes, &value, origin))
        stop(h, 1, pc, address, bytes);
    h->result->reads++;
    return bytes < 8 ? value & ((UINT64_C(1) << (bytes * 8)) - 1) : value;
}

static U read_word(Context *h, U pc, U address, unsigned bytes) {
    U origin;
    U value = read_typed(h, pc, address, bytes, &origin);
    if (origin)
        stop(h, 5, pc, origin, bytes);
    return value;
}

static void write_typed(Context *h, U pc, U address, unsigned bytes, U value, U origin) {
    if (bytes < 8)
        value &= (UINT64_C(1) << (bytes * 8)) - 1;
    if (!h->bus || !h->bus->write ||
        !h->bus->write(h->bus->opaque, pc, address, bytes, value, origin))
        stop(h, 2, pc, address, bytes);
    h->result->writes++;
}

static void write_word(Context *h, U pc, U address, unsigned bytes, U value) {
    write_typed(h, pc, address, bytes, value, 0);
}

static void compare(Context *h, U a, U b, unsigned bits) {
    U mask = bits == 32 ? UINT32_MAX : UINT64_MAX;
    U sign = UINT64_C(1) << (bits - 1);
    a &= mask;
    b &= mask;
    U difference = (a - b) & mask;
    h->state.cpu.nzcv = (difference & sign ? 8 : 0) | (!difference ? 4 : 0) |
                       (a >= b ? 2 : 0) | (((a ^ b) & (a ^ difference) & sign) ? 1 : 0);
    h->state.cpu.nzcv_known = 1;
}

static U adds(Context *h, U a, U b) {
    U value = a + b;
    h->state.cpu.nzcv = (value >> 63 ? 8 : 0) | (!value ? 4 : 0) |
                       (value < a ? 2 : 0) | ((~(a ^ b) & (a ^ value)) >> 63);
    h->state.cpu.nzcv_known = 1;
    return value;
}

/* The authentic leaf uses 24-byte rows: physical base, virtual base and
 * 32-bit 16KB-page count. Its plain RET consumes the actual current LR. */
static void translate(Context *h, U expected_return) {
    U *x = h->state.cpu.x;
    reg(h, 0, K(8726c8c));
    reg(h, 1, K(8726c8c));
    set(h, 8, K(7ad6000));
    set(h, 8, read_word(h, K(8726c94), x[8] + 0x468, 1));
    if (!x[8])
        stop(h, 3, K(8726d04), 0, 0);
    if (!x[1])
        stop(h, 3, K(8726d14), 0, 0);
    set(h, 8, K(7ad6000));
    set(h, 8, read_word(h, K(8726ca4), x[8] + 0x470, 8));
    set(h, 8, read_word(h, K(8726ca8), x[8], 4));
    if (!x[8])
        stop(h, 3, K(8726d0c), 0, 0);
    set(h, 9, K(7ad6000));
    set(h, 9, read_word(h, K(8726cb4), x[9] + 0x478, 8));
    set(h, 9, x[9] + 8);
    for (;;) {
        set(h, 10, read_word(h, K(8726ccc), x[9] - 8, 8));
        h->result->translation_rows++;
        compare(h, x[10], x[0], 64);
        if (x[10] <= x[0]) {
            set(h, 11, read_word(h, K(8726cd8), x[9] + 8, 4));
            set(h, 11, x[10] + (x[11] << 14));
            compare(h, x[11], x[0], 64);
            if (x[11] > x[0])
                break;
        }
        set(h, 9, x[9] + 24);
        U old_count = x[8];
        set(h, 8, x[8] - 1);
        compare(h, old_count, 1, 64);
        if (!x[8])
            stop(h, 3, K(8726d0c), 0, 0);
    }
    set(h, 8, read_word(h, K(8726ce8), x[9], 8));
    set(h, 9, x[0] - x[10]);
    set(h, 8, adds(h, x[8], x[9]));
    if (!x[8])
        stop(h, 3, K(8726d0c), 0, 0);
    set(h, 0, 0);
    write_word(h, K(8726cfc), x[1], 8, x[8]);
    U actual_return = reg(h, 30, K(8726d00));
    if (actual_return != expected_return)
        stop(h, 4, actual_return, actual_return, 0);
    h->result->translation_returns++;
}

static void call_translate(Context *h, U return_pc) {
    set(h, 30, return_pc);
    translate(h, return_pc);
}

static U translation_result(Context *h, U load_pc, U stack) {
    set(h, 8, read_word(h, load_pc, stack + 0x18, 8));
    compare(h, reg(h, 0, load_pc + 4), 0, 32);
    return (uint32_t)h->state.cpu.x[0] ? 0 : h->state.cpu.x[8];
}

static void zero_line(Context *h, U pc, U address) {
    for (unsigned i = 0; i < 4; ++i) {
        write_word(h, pc + i * 4, address + i * 16, 8, h->state.cpu.x[1]);
        write_word(h, pc + i * 4, address + i * 16 + 8, 8, h->state.cpu.x[1]);
    }
}

/* The large bzero arm uses normal stores at both ends. Interior lines
 * require an explicit DC ZVA capability and writable output storage. */
static void zero_and_publish(Context *h) {
    U *x = h->state.cpu.x;
    const U entry = K(7fc0c20);
    U base = reg(h, 0, entry), bytes = reg(h, 2, entry);
    if (reg(h, 1, entry) || bytes < 128)
        stop(h, 5, entry, base, bytes);
    h->result->clear_started = 1;
    h->result->clear_va = base;
    h->result->clear_bytes = bytes;
    zero_line(h, entry, base);
    set(h, 3, (base + 64) & ~UINT64_C(63));
    set(h, 2, bytes + base);
    set(h, 4, x[3] + 64);
    U previous = x[2];
    set(h, 2, previous - x[4]);
    compare(h, previous, x[4], 64);
    if (previous > x[4]) {
        do {
            U fault = 0;
            if (!h->bus->action ||
                !h->bus->action(h->bus->opaque, 10, K(7fc0c48), x[3], &fault)) {
                if (fault == 2)
                    stop(h, 2, K(7fc0c48), x[3], 64);
                stop(h, 3, K(7fc0c48), UINT64_C(0xd50b7423), 0);
            }
            h->result->actions++;
            set(h, 3, x[3] + 64);
            previous = x[2];
            set(h, 2, previous - 64);
            compare(h, previous, 64, 64);
        } while (previous > 64);
    }
    set(h, 3, x[3] + x[2]);
    zero_line(h, K(7fc0c5c), x[3]);
    U sp = reg(h, 29, K(7fc0c6c));
    h->state.cpu.sp = sp;
    U fp = read_word(h, K(7fc0c70), sp, 8);
    U lr = read_word(h, K(7fc0c70), sp + 8, 8);
    set(h, 29, fp);
    set(h, 30, lr);
    h->state.cpu.sp = sp + 16;
    U next = h->state.cpu.sp;
    if (!h->bus->action || !h->bus->action(h->bus->opaque, 18, K(7fc0c74), lr, &next))
        stop(h, 3, K(7fc0c74), UINT64_C(0xd65f0fff), 0);
    h->result->actions++;
    if (next != K(814cb98))
        stop(h, 4, next, next, 0);

    /* pmap_data_bootstrap threads the final descriptor in each PTD page. */
    U count = (uint32_t)reg(h, 24, K(814cb98));
    compare(h, count, UINT32_C(0xfffffd8b), 32);
    if (count >= UINT32_C(0xfffffd8b)) {
        set(h, 8, read_word(h, K(814cba0), reg(h, 21, K(814cba0)) + 0x8c0, 4));
    } else {
        set(h, 9, K(abea000));
        set(h, 11, read_word(h, K(814cbac), x[9] + 0x870, 8));
        set(h, 8, read_word(h, K(814cbb0), reg(h, 21, K(814cbb0)) + 0x8c0, 4));
        set(h, 10, (uint32_t)(x[8] - 1) * UINT64_C(24));
        set(h, 12, reg(h, 22, K(814cbc0)));
        do {
            write_word(h, K(814cbc4), reg(h, 23, K(814cbc4)) + x[10], 8, x[11]);
            set(h, 11, x[23]);
            set(h, 23, x[23] + 0x4000);
            compare(h, x[12], 1, 32);
            set(h, 12, (uint32_t)(x[12] - 1));
        } while (x[12]);
        set(h, 10, x[23] - 0x4000);
        write_word(h, K(814cbdc), x[9] + 0x870, 8, x[10]);
    }
    set(h, 8, (uint32_t)(x[8] * reg(h, 22, K(814cbe0))));
    set(h, 9, K(abea000));
    write_word(h, K(814cbe8), x[9] + 0x878, 4, x[8]);
    set(h, 8, K(abea880));
    set(h, 9, 17);
    write_word(h, K(814cbf8), x[8] + 8, 8, x[9]);
    write_word(h, K(814cbfc), x[8], 8, 0);
    set(h, 8, read_word(h, K(814cc00), reg(h, 20, K(814cc00)) + 0xe8, 8));
    set(h, 9, K(79d8000));
    write_word(h, K(814cc08), x[9] + 0x8d0, 8, x[8]);
    set(h, 8, x[8] + 0x50000);
    write_word(h, K(814cc10), x[20] + 0xe8, 8, x[8]);
    write_word(h, K(814cc18), x[9] + 0x8d8, 8, x[8]);
}

static void zero_prefix(Context *h) {
    U *x = h->state.cpu.x;
    U lr = reg(h, 30, K(7fc0c00));
    if (!h->state.cpu.sp_known)
        stop(h, 5, K(7fc0c00), 31, 8);
    U signed_lr = h->state.cpu.sp;
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, 17, K(7fc0c00), lr, &signed_lr))
        stop(h, 3, K(7fc0c00), UINT64_C(0xd503237f), 0);
    h->result->actions++;
    set(h, 30, signed_lr);
    /* Actual pre-index STP has no writeback when its first access faults. */
    U stack = h->state.cpu.sp - 16;
    write_word(h, K(7fc0c04), stack, 8, reg(h, 29, K(7fc0c04)));
    write_word(h, K(7fc0c04), stack + 8, 8, reg(h, 30, K(7fc0c04)));
    h->state.cpu.sp = stack;
    set(h, 29, stack);
    set(h, 2, reg(h, 1, K(7fc0c0c)));
    set(h, 1, 0);
    set(h, 3, reg(h, 0, K(7fc0c14)));
    compare(h, x[2], 0x80, 64);
    if (x[2] < 0x80)
        stop(h, 3, K(7fc0d00), 0, 0);
    zero_and_publish(h);
}

static void run(Context *h) {
    U *x = h->state.cpu.x;
    U stack = h->state.cpu.sp;
    h->result->pp_attr_pa = reg(h, 0, K(8726c8c));
    translate(h, K(814cab0));
    set(h, 8, translation_result(h, K(814cab0), stack));
    set(h, 9, K(79d8000));
    write_word(h, K(814cac0), x[9] + 0x8a8, 8, x[8]);
    h->result->pp_attr_va = x[8];
    set(h, 8, read_word(h, K(814cac4), reg(h, 20, K(814cac4)) + 0xe8, 8));
    set(h, 8, x[8] + ((U)(uint32_t)reg(h, 24, K(814cac8)) << 1));
    set(h, 8, x[8] + 7);
    set(h, 0, x[8] & ~UINT64_C(7));
    h->result->pv_head_pa = x[0];
    write_word(h, K(814cad4), x[20] + 0xe8, 8, x[0]);
    write_word(h, K(814cad8), stack + 0x18, 8, 0);
    set(h, 1, stack + 0x18);
    call_translate(h, K(814cae4));
    set(h, 8, translation_result(h, K(814cae4), stack));
    set(h, 9, K(79d8000));
    write_word(h, K(814caf4), x[9] + 0x8b0, 8, x[8]);
    h->result->pv_head_va = x[8];
    set(h, 8, read_word(h, K(814caf8), x[20] + 0xe8, 8));
    set(h, 8, x[8] + reg(h, 26, K(814cafc)));
    U before_rounding = x[8];
    set(h, 8, adds(h, x[8], reg(h, 25, K(814cb00))));
    if (x[8] < before_rounding)
        stop(h, 3, K(814cc48), 0, 0);
    set(h, 9, reg(h, 23, K(814cb08)) >> 24);
    set(h, 9, (uint32_t)x[9] & UINT32_C(0xfffffffe));
    set(h, 10, UINT32_C(0xd6e5));
    set(h, 10, UINT32_C(0x6830d6e5));
    set(h, 9, (U)(uint32_t)x[9] * (uint32_t)x[10]);
    set(h, 9, x[9] >> 40);
    set(h, 24, (uint32_t)((uint32_t)x[9] * (uint32_t)reg(h, 22, K(814cb20))));
    set(h, 9, (uint32_t)(x[24] + 0x275));
    set(h, 9, (U)(uint32_t)x[9] * (uint32_t)x[10]);
    set(h, 22, x[9] >> 40);
    set(h, 25, (uint32_t)(x[22] << 14));
    h->result->ptd_pages = x[22];
    h->result->ptd_bytes = x[25];
    set(h, 0, x[8] & ~UINT64_C(0x3fff));
    h->result->ptd_root_pa = x[0];
    write_word(h, K(814cb38), x[20] + 0xe8, 8, x[0]);
    write_word(h, K(814cb3c), stack + 0x18, 8, 0);
    set(h, 1, stack + 0x18);
    call_translate(h, K(814cb48));
    set(h, 23, translation_result(h, K(814cb48), stack));
    h->result->ptd_root_va = x[23];
    set(h, 8, read_word(h, K(814cb54), x[20] + 0xe8, 8));
    set(h, 9, 0x3fff);
    set(h, 8, x[8] + x[25]);
    before_rounding = x[8];
    set(h, 8, adds(h, x[8], x[9]));
    if (x[8] < before_rounding)
        stop(h, 3, K(814cc4c), 0, 0);
    set(h, 8, x[8] & ~UINT64_C(0x3fff));
    write_word(h, K(814cb6c), x[20] + 0xe8, 8, x[8]);
    write_word(h, K(814cb70), stack + 0x18, 8, 0);
    set(h, 1, stack + 0x18);
    set(h, 0, reg(h, 19, K(814cb78)));
    h->result->clear_pa = x[0];
    call_translate(h, K(814cb80));
    set(h, 8, read_word(h, K(814cb80), stack + 0x18, 8));
    set(h, 9, read_word(h, K(814cb84), x[20] + 0xe8, 8));
    set(h, 1, x[9] - x[19]);
    compare(h, x[0], 0, 32);
    set(h, 0, (uint32_t)x[0] ? 0 : x[8]);
    h->result->clear_va = x[0];
    h->result->clear_bytes = x[1];
    set(h, 30, K(814cb98));
    zero_prefix(h);
}

static U cpu_action(Context *h, unsigned kind, U pc, U word) {
    int signing = kind == 17 || kind == 18 || kind == 22;
    U value = signing ? h->state.cpu.sp : 0;
    U input = signing ? reg(h, 30, pc) : word;
    if (kind == 24)
        input = reg(h, 0, pc);
    if (kind == 27)
        input = reg(h, 2, pc);
    if (kind == 29 || kind == 32)
        input = reg(h, word & 31, pc);
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, pc, input, &value))
        stop(h, 3, pc, word, 0);
    h->result->actions++;
    return value;
}

static void save_pair(Context *h, U pc, U addr, unsigned first, unsigned second) {
    write_word(h, pc, addr, 8, reg(h, first, pc));
    write_word(h, pc, addr + 8, 8, reg(h, second, pc));
}

static void restore_pair(Context *h, U pc, U addr, unsigned first, unsigned second) {
    U low = read_word(h, pc, addr, 8);
    U high = read_word(h, pc, addr + 8, 8);
    set(h, first, low);
    set(h, second, high);
}

/* libsptm_kvtophys chooses the address-translation instruction for the
 * static boot CPU's per-CPU data outside the published linear range. */
static void enter_cpu_translation(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8726990), UINT64_C(0xd503237f)));
    U sp = h->state.cpu.sp - 0x20;
    save_pair(h, K(8726994), sp, 20, 19);
    h->state.cpu.sp = sp;
    save_pair(h, K(8726998), sp + 16, 29, 30);
    set(h, 29, sp + 16);
    set(h, 8, K(7ad6000));
    set(h, 8, read_word(h, K(87269a4), x[8] + 0x468, 1));
    if (!x[8])
        stop(h, 4, K(8726a28), K(8726a28), 0);
    set(h, 19, x[1]);
    if (!x[1])
        stop(h, 4, K(8726a30), K(8726a30), 0);
    set(h, 20, x[0]);
    set(h, 8, K(7ad6000));
    set(h, 8, read_word(h, K(87269bc), x[8] + 0x490, 8));
    set(h, 9, K(7ad6000));
    set(h, 9, read_word(h, K(87269c4), x[9] + 0x498, 8));
    compare(h, x[8], x[0], 64);
    if (x[8] <= x[0]) {
        compare(h, x[9], x[0], 64);
        if (x[9] > x[0])
            stop(h, 4, K(8726a38), K(8726a38), 0);
    } else {
        h->state.cpu.nzcv = 0;
    }
    set(h, 0, x[20]);
    set(h, 30, K(87269dc));
}

/* The AT instruction publishes PAR in the caller's AP register bank.
 * A missing bank/table stops the instruction. A reported translation fault
 * instead takes the guest's own fallback after the interrupt mask restore. */
static void address_read(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 2, cpu_action(h, 9, K(8726880), UINT64_C(0xd53b4222)));
    cpu_action(h, 23, K(8726884), UINT64_C(0xd50343df));
    cpu_action(h, 24, K(8726888), UINT64_C(0xd5087800));
    cpu_action(h, 25, K(872688c), UINT64_C(0xd5033fdf));
    set(h, 1, cpu_action(h, 26, K(8726890), UINT64_C(0xd5387401)));
    cpu_action(h, 27, K(8726894), UINT64_C(0xd51b4222));
    if (x[1] & 1) {
        set(h, 0, 0);
    } else {
        set(h, 1, (x[1] & ~UINT64_C(0xfff)) | (x[0] & 0xfff));
        set(h, 0, x[1] & UINT64_C(0xffffffffffff));
    }
    U lr = reg(h, 30, K(87268a4));
    if (lr != K(87269dc))
        stop(h, 4, lr, lr, 0);
}

static void translation_fallback(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, K(7ad6000));
    set(h, 10, read_word(h, K(87269e8), x[8] + 0x4a0, 8));
    set(h, 8, K(7ad6000));
    set(h, 8, read_word(h, K(87269f0), x[8] + 0x480, 8));
    compare(h, x[10], x[8], 64);
    U below = x[10] < x[8];
    set(h, 8, x[10] - x[8]);
    if (below)
        stop(h, 4, K(8726a98), K(8726a98), 0);
    set(h, 9, K(7ad6000));
    set(h, 9, read_word(h, K(8726a00), x[9] + 0x488, 8));
    compare(h, x[9], x[10], 64);
    if (x[9] <= x[10])
        stop(h, 4, K(8726a98), K(8726a98), 0);
    set(h, 9, K(7ad6000));
    set(h, 9, read_word(h, K(8726a10), x[9] + 0x4a8, 8));
    set(h, 8, x[9] + ((x[8] >> 10) & UINT64_C(0x3ffffffffffff0)));
    if (!x[8])
        stop(h, 4, K(8726c7c), K(8726c7c), 0);
    set(h, 8, read_word(h, K(8726b20), x[8] + 10, 1));
    stop(h, 4, K(8726b24), K(8726b24), 0);
}

static void finish_cpu_translation(Context *h, U expected_lr) {
    U *x = h->state.cpu.x;
    address_read(h);
    set(h, 8, x[0]);
    if (!x[0])
        translation_fallback(h);
    set(h, 0, 0);
    write_word(h, K(8726a90), reg(h, 19, K(8726a90)), 8, x[8]);
    U sp = h->state.cpu.sp;
    restore_pair(h, K(8726c80), sp + 0x10, 29, 30);
    restore_pair(h, K(8726c84), sp, 20, 19);
    h->state.cpu.sp = sp + 0x20;
    U next = cpu_action(h, 18, K(8726c88), UINT64_C(0xd65f0fff));
    if (next != expected_lr)
        stop(h, 4, next, next, 0);
    h->result->translation_returns++;
}

static void publish_cpu_buffers(Context *h) {
    U *x = h->state.cpu.x;
    finish_cpu_translation(h, K(814ecfc));
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(814ed00), sp + 0x28, 8));
    write_word(h, K(814ed04), reg(h, 21, K(814ed04)) + 0x810, 8, x[8]);
    set(h, 20, x[21] + 0x610);
    write_word(h, K(814ed0c), sp + 0x28, 8, 0);
    set(h, 1, sp + 0x28);
    set(h, 0, x[20]);
    set(h, 30, K(814ed1c));
    enter_cpu_translation(h);
    finish_cpu_translation(h, K(814ed1c));
    set(h, 8, read_word(h, K(814ed20), sp + 0x28, 8));
    write_word(h, K(814ed24), x[21] + 0x818, 8, x[8]);
    set(h, 8, K(7a65000));
    set(h, 8, read_word(h, K(814ed2c), x[8] + 0x250, 8));
    set(h, 9, 0x78);
    set(h, 8, x[8] + (uint32_t)reg(h, 19, K(814ed34)) * x[9]);
}

/* Read the current topology row, enter the CPU-index lookup stub and
 * pause at its outgoing branch. The calling per-CPU frame is still live. */
static void enter_cpu_index_lookup(Context *h) {
    U row = reg(h, 8, K(814ed38));
    set(h, 0, read_word(h, K(814ed38), row + 4, 4));
    set(h, 30, K(814ed40));
    set(h, 16, 0x13);
    h->result->stop = K(a8c8cc4);
}

static void boot_cpu(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, cpu_action(h, 8, K(814cc1c), UINT64_C(0xd538d088)));
    set(h, 8, read_word(h, K(814cc20), x[8] + 0x1a0, 8));
    set(h, 0, (uint32_t)(int32_t)(int16_t)read_word(h, K(814cc24), x[8], 2));
    restore_pair(h, K(814cc28), sp + 0x60, 29, 30);
    restore_pair(h, K(814cc2c), sp + 0x50, 20, 19);
    restore_pair(h, K(814cc30), sp + 0x40, 22, 21);
    restore_pair(h, K(814cc34), sp + 0x30, 24, 23);
    restore_pair(h, K(814cc38), sp + 0x20, 26, 25);
    h->state.cpu.sp = sp + 0x70;
    set(h, 30, cpu_action(h, 22, K(814cc40), UINT64_C(0xd50323ff)));

    /* Tail call into pmap_cpu_data_init_internal on the original caller SP. */
    set(h, 30, cpu_action(h, 17, K(814ecb0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    sp = h->state.cpu.sp;
    save_pair(h, K(814ecb8), sp + 0x30, 22, 21);
    save_pair(h, K(814ecbc), sp + 0x40, 20, 19);
    save_pair(h, K(814ecc0), sp + 0x50, 29, 30);
    set(h, 29, sp + 0x50);
    set(h, 19, x[0]);
    set(h, 8, cpu_action(h, 8, K(814eccc), UINT64_C(0xd538d088)));
    set(h, 9, read_word(h, K(814ecd0), x[8] + 0x1a0, 8));
    write_word(h, K(814ecd4), x[9] + 0x2d8, 4, x[0]);
    set(h, 8, read_word(h, K(814ecd8), x[8] + 0x198, 8));
    set(h, 9, K(ab4b000));
    set(h, 21, x[9] + x[8]);
    set(h, 20, x[21] + 0x10);
    write_word(h, K(814ecec), sp + 0x28, 8, 0);
    set(h, 1, sp + 0x28);
    set(h, 0, x[20]);
    set(h, 30, K(814ecfc));
    enter_cpu_translation(h);
}

/* arm_init_sptm.c:691..694. The optimized caller follows boot_cpu and
 * sign-extends the row's logical ID before using it as a slot index. */
static void select_boot_cpu(Context *h) {
    set(h, 8, K(7a65000));
    U row = read_word(h, K(814f988), K(7a65260), 8);
    set(h, 8, row);
    U logical = read_word(h, K(814f98c), row, 4);
    if (logical & UINT64_C(0x80000000))
        logical |= UINT64_C(0xffffffff00000000);
    set(h, 8, logical);
    set(h, 9, K(7a78000));
    write_word(h, K(814f994), K(7a78db8), 4, logical);
    set(h, 23, K(ab4c630));
    write_word(h, K(814f9a0), h->state.cpu.x[23], 2, logical);
}

/* arm_init_sptm.c:694..701. The static stack labels are addresses.
 * Only the CpuDataEntries physical field uses the saved BootArgs pair. */
static void publish_boot_cpu_entry(Context *h) {
    U cpu = reg(h, 23, K(814f9ac));
    set(h, 9, K(ac04000));
    write_word(h, K(814f9ac), cpu + 0x18, 8, h->state.cpu.x[9]);
    set(h, 9, cpu + 0x10);
    set(h, 16, K(ac04000));
    U modifier = (h->state.cpu.x[9] & UINT64_C(0xffffffffffff)) | UINT64_C(0xe94d000000000000);
    set(h, 17, modifier);
    U signed_stack = modifier;
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, 28, K(814f9c4), h->state.cpu.x[16], &signed_stack))
        stop(h, 3, K(814f9c4), UINT64_C(0xdac10a30), 0);
    h->result->actions++;
    set(h, 16, signed_stack);
    set(h, 9, K(ac0c000));
    write_word(h, K(814f9d0), cpu + 0x10, 8, signed_stack);
    write_word(h, K(814f9d4), cpu + 0x20, 8, h->state.cpu.x[9]);
    set(h, 9, K(ab82168));
    set(h, 10, K(79d89f0));
    U slot = h->state.cpu.x[9] + (reg(h, 8, K(814f9e8)) << 4);
    set(h, 8, slot);
    U virt = read_word(h, K(814f9ec), K(79d89f0), 8);
    U phys = read_word(h, K(814f9ec), K(79d89f8), 8);
    set(h, 10, virt);
    set(h, 9, phys + cpu - virt);
    write_word(h, K(814f9f8), slot, 8, h->state.cpu.x[9]);
    write_word(h, K(814f9f8), slot + 8, 8, cpu);
    h->result->stop = K(814f9fc);
}

/* memcpy's forward path for the fixed 0x578-byte thread image. The first
 * transfer straddles the alignment boundary. The last two groups overlap. */
static void load_group(Context *h, U pc, U source, unsigned first) {
    for (unsigned i = 0; i < 4; ++i)
        set(h, first + i, read_word(h, pc + 4 * (i / 2), source + 8 * i, 8));
}

static void store_group(Context *h, U pc, U dest, unsigned first) {
    for (unsigned i = 0; i < 4; ++i)
        write_word(h, pc + 4 * (i / 2), dest + 8 * i, 8, h->state.cpu.x[first + i]);
}

static void copy_boot_template(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(7fc0a50), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 16;
    U sp = h->state.cpu.sp;
    write_typed(h, K(7fc0a54), sp, 8, x[29], h->state.origin[29]);
    write_word(h, K(7fc0a54), sp + 8, 8, x[30]);
    set(h, 29, sp);
    set(h, 3, (x[0] + 32) & ~UINT64_C(31));
    load_group(h, K(7fc0a7c), x[1], 12);
    set(h, 5, x[3] - x[0]);
    set(h, 1, x[1] + x[5]);
    load_group(h, K(7fc0a8c), x[1], 8);
    set(h, 1, x[1] + 32);
    set(h, 2, x[2] - x[5]);
    store_group(h, K(7fc0a9c), x[0], 12);
    set(h, 2, x[2] - 64);
    do {
        store_group(h, K(7fc0aac), x[3], 8);
        set(h, 3, x[3] + 32);
        load_group(h, K(7fc0ab8), x[1], 8);
        set(h, 1, x[1] + 32);
        compare(h, x[2], 32, 64);
        set(h, 2, x[2] - 32);
    } while ((h->state.cpu.nzcv & 6) == 2); /* B.HI: carry set, zero clear. */
    set(h, 1, x[1] + x[2]);
    load_group(h, K(7fc0ad0), x[1], 12);
    store_group(h, K(7fc0ad8), x[3], 8);
    set(h, 3, x[3] + x[2]);
    store_group(h, K(7fc0ae4), x[3] + 32, 12);
    U origin;
    U fp = read_typed(h, K(7fc0af0), sp, 8, &origin);
    if (origin && origin != 30)
        stop(h, 5, K(7fc0af0), origin, 8);
    set(h, 29, fp);
    if (origin) {
        h->state.origin[29] = origin;
        h->state.cpu.known_mask &= ~(UINT64_C(1) << 29);
    }
    set(h, 30, read_word(h, K(7fc0af0), sp + 8, 8));
    h->state.cpu.sp += 16;
    U next = cpu_action(h, 18, K(7fc0af4), UINT64_C(0xd65f0fff));
    if (next != K(814fa24))
        stop(h, 4, next, next, 0);
}

static void set_current_thread(Context *h) {
    U *x = h->state.cpu.x;
    cpu_action(h, 29, K(7fc5a44), UINT64_C(0xd518d080));
    set(h, 1, read_word(h, K(7fc5a48), x[0] + 0x1a0, 8));
    write_word(h, K(7fc5a4c), x[1] + 0x28, 8, x[0]);
    set(h, 2, read_word(h, K(7fc5a50), x[1] + 0x428, 8));
    cpu_action(h, 29, K(7fc5a54), UINT64_C(0xd51bd042));
    set(h, 1, read_word(h, K(7fc5a58), x[0] + 0x130, 8));
    cpu_action(h, 29, K(7fc5a5c), UINT64_C(0xd51bd061));
    h->result->stop = reg(h, 30, K(7fc5a60));
}

/* arm_init_sptm.c:703..713. The boot CPU pointer in X23 is inherited
 * from the slot publication. The TPIDR writes use the live record fields. */
static void publish_boot_thread(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 1, K(79d3488));
    set(h, 8, x[1] + 0x2f8);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    write_word(h, K(814fa0c), x[8], 8, 0);
    write_word(h, K(814fa0c), x[8] + 8, 8, 0);
    set(h, 19, K(ac15d88));
    set(h, 0, x[19]);
    set(h, 2, 0x578);
    set(h, 30, K(814fa24));
    copy_boot_template(h);
    set(h, 8, 0x5f);
    write_word(h, K(814fa28), x[19] + 0x1ec, 2, x[8]);
    set(h, 8, read_word(h, K(814fa30), K(ab2c7f0), 8));
    write_word(h, K(814fa34), x[8], 8, x[19]);
    set(h, 8, 0xfffff);
    write_word(h, K(814fa3c), x[19] + 0x4a0, 4, x[8]);
    write_word(h, K(814fa40), x[19] + 0x198, 8, 0);
    write_word(h, K(814fa40), x[19] + 0x1a0, 8, reg(h, 23, K(814fa40)));
    set(h, 0, x[19]);
    set(h, 30, K(814fa4c));
    set_current_thread(h);
    write_word(h, K(814fa4c), x[19] + 0x1a8, 4, 0);
    h->result->stop = K(814fa50);
}

/* Store complete opaque caller registers without using them in arithmetic. */
static void save_caller(Context *h, U pc, U address, unsigned index) {
    write_typed(h, pc, address, 8, h->state.cpu.x[index], h->state.origin[index]);
}

static void restore_caller(Context *h, U pc, U address, unsigned index) {
    U origin;
    U value = read_typed(h, pc, address, 8, &origin);
    if (origin && origin != index + 1)
        stop(h, 5, pc, origin, 8);
    set(h, index, value);
    if (origin) {
        h->state.origin[index] = origin;
        h->state.cpu.known_mask &= ~(UINT64_C(1) << index);
    }
}

static void sign_callback(Context *h, U pc) {
    U callback = reg(h, 17, pc);
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, 30, pc, reg(h, 16, pc), &callback))
        stop(h, 3, pc, UINT64_C(0xdac10230), 0);
    h->result->actions++;
    set(h, 16, callback);
}

/* PE_register_timebase_callback and timebase_callback. The early caller
 * passes the PE clock frequency and the denominator in its own stack. */
static void register_timebase(Context *h) {
    U *x = h->state.cpu.x;
    U argument = h->state.cpu.sp + 0x40;
    set(h, 16, K(816253c));
    set(h, 17, 0x2abe);
    sign_callback(h, K(814fa5c));
    set(h, 8, K(abf8000));
    write_word(h, K(814fa64), K(abf84b8), 8, x[16]);
    set(h, 8, K(aba4000));
    set(h, 8, read_word(h, K(814fa6c), K(aba45e8), 8));
    write_word(h, K(814fa70), argument, 8, x[8]);
    save_caller(h, K(814fa70), argument + 8, 22);
    set(h, 0, argument);
    set(h, 30, K(814fa7c));
    set(h, 30, cpu_action(h, 17, K(816253c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U frame = h->state.cpu.sp + 0x20;
    save_caller(h, K(8162544), frame, 29);
    write_word(h, K(8162544), frame + 8, 8, x[30]);
    set(h, 29, frame);
    set(h, 9, read_word(h, K(816254c), argument + 8, 8));
    set(h, 8, x[9] - 5);
    adds(h, x[8], 4);
    if (x[9] < 1 || x[9] > 4) {
        h->result->stop = K(81625e0);
        return;
    }
    set(h, 8, read_word(h, K(816255c), argument, 8));
    compare(h, x[8], x[9], 64);
    if (x[8] < x[9]) {
        h->result->stop = K(81625e0);
        return;
    }
    /* Reduce 1e9 * timebase_den / timebase_num by Euclid's algorithm. */
    set(h, 9, x[9] * UINT64_C(1000000000));
    compare(h, x[9], x[8], 64);
    U bigger = x[9] > x[8] ? x[9] : x[8];
    U smaller = x[9] < x[8] ? x[9] : x[8];
    while (smaller) {
        U remainder = bigger % smaller;
        bigger = smaller;
        smaller = remainder;
    }
    set(h, 11, bigger);
    set(h, 12, smaller);
    set(h, 9, x[9] / bigger);
    set(h, 10, K(ab28000));
    set(h, 8, x[8] / bigger);
    write_word(h, K(81625b0), x[10] + 8, 4, x[9]);
    write_word(h, K(81625b0), x[10] + 12, 4, x[8]);
    set(h, 8, read_word(h, K(81625b4), argument, 8));
    set(h, 9, read_word(h, K(81625b4), argument + 8, 8));
    set(h, 8, x[9] ? x[8] / x[9] : 0);
    set(h, 11, UINT64_C(0x431bde83));
    set(h, 9, ((uint32_t)x[8] * x[11]) >> 50);
    write_word(h, K(81625d0), x[10], 4, x[8]);
    write_word(h, K(81625d0), x[10] + 4, 4, x[9]);
    restore_caller(h, K(81625d4), frame, 29);
    set(h, 30, read_word(h, K(81625d4), frame + 8, 8));
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(81625dc), UINT64_C(0xd65f0fff));
    if (next != K(814fa7c))
        stop(h, 4, next, next, 0);
    h->result->stop = next;
}

/* arm_init's first early trace uses a bounded 32-byte copy. These helpers
 * cover the short, nonoverlapping case with a NUL in the first two vectors.
 * All stack slots belong to the current caller, including opaque X20/X21. */
static void trace_leaf_enter(Context *h, U start, U lr) {
    set(h, 30, lr);
    set(h, 30, cpu_action(h, 17, start, UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 16;
    save_caller(h, start + 4, h->state.cpu.sp, 29);
    save_caller(h, start + 4, h->state.cpu.sp + 8, 30);
    set(h, 29, h->state.cpu.sp);
}

static void trace_return(Context *h, U pair_pc, U ret_pc, U lr) {
    U frame = h->state.cpu.sp;
    restore_caller(h, pair_pc, frame, 29);
    restore_caller(h, pair_pc, frame + 8, 30);
    h->state.cpu.sp += 16;
    U next = cpu_action(h, 18, ret_pc, UINT64_C(0xd65f0fff));
    if (next != lr)
        stop(h, 4, next, next, 0);
}

static void load_vector(Context *h, U pc, U address, unsigned index) {
    for (unsigned i = 0; i < 2; ++i)
        h->state.cpu.q[2 * index + i] = read_word(h, pc, address + i * 8, 8);
    h->state.q_known_mask |= UINT64_C(1) << index;
}

static void trace_string_length(Context *h) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    trace_leaf_enter(h, K(7fc682c), K(81263a8));
    set(h, 2, x[0] & ~UINT64_C(15));
    load_vector(h, K(7fc683c), x[2], 0);
    load_vector(h, K(7fc6844), K(7fc6800), 2);
    set(h, 4, x[0] & 15);
    load_vector(h, K(7fc6850), K(7fc6810) - x[4], 1);
    q[0] |= q[2];
    q[1] |= q[3];
    set(h, 1, x[1] + x[4]);
    for (;;) {
        unsigned char lanes[16], indices[16];
        memcpy(lanes, q, sizeof(lanes));
        memcpy(indices, q + 4, sizeof(indices));
        if (memchr(lanes, 0, sizeof(lanes))) {
            unsigned first = 255;
            for (unsigned i = 0; i < 16; ++i) {
                lanes[i] = lanes[i] ? 255 : indices[i];
                if (lanes[i] < first)
                    first = lanes[i];
            }
            memcpy(q, lanes, sizeof(lanes));
            q[2] = first;
            q[3] = 0;
            set(h, 3, first);
            compare(h, x[1], first, 64);
            if (x[1] > first)
                set(h, 1, first);
            set(h, 0, x[2] - x[0] + x[1]);
            break;
        }
        if (x[1] <= 16)
            stop(h, 4, K(7fc6878), x[1], 0);
        set(h, 1, x[1] - 16);
        set(h, 2, x[2] + 16);
        load_vector(h, K(7fc6860), x[2], 0);
    }
    trace_return(h, K(7fc68b8), K(7fc68bc), K(81263a8));
}

static void copy_short(Context *h, U lr) {
    U *x = h->state.cpu.x;
    trace_leaf_enter(h, K(7fc0a50), lr);
    set(h, 3, x[0] - x[1]);
    compare(h, x[3], x[2], 64);
    if (x[3] < x[2])
        stop(h, 4, K(7fc0b2c), x[2], 0);
    set(h, 3, x[0]);
    compare(h, x[2], 64, 64);
    if (x[2] >= 64)
        stop(h, 4, K(7fc0a74), x[2], 0);
    while (x[2] >= 8) {
        set(h, 2, x[2] - 8);
        set(h, 6, read_word(h, K(7fc0af8), x[1], 8));
        set(h, 1, x[1] + 8);
        write_word(h, K(7fc0afc), x[3], 8, x[6]);
        set(h, 3, x[3] + 8);
    }
    set(h, 2, adds(h, x[2] - 8, 8));
    while (x[2]) {
        set(h, 6, read_word(h, K(7fc0b10), x[1], 1));
        set(h, 1, x[1] + 1);
        write_word(h, K(7fc0b14), x[3], 1, x[6]);
        set(h, 3, x[3] + 1);
        compare(h, x[2], 1, 64);
        set(h, 2, x[2] - 1);
    }
    trace_return(h, K(7fc0b24), K(7fc0b28), lr);
}

static void trace_string_copy(Context *h, U lr) {
    U *x = h->state.cpu.x;
    U dst = x[0], src = x[1], capacity = x[2];
    set(h, 30, lr);
    set(h, 30, cpu_action(h, 17, K(8126370), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8126378), sp + 0x30, 22);
    save_caller(h, K(8126378), sp + 0x38, 21);
    save_caller(h, K(812637c), sp + 0x40, 20);
    save_caller(h, K(812637c), sp + 0x48, 19);
    save_caller(h, K(8126380), sp + 0x50, 29);
    save_caller(h, K(8126380), sp + 0x58, 30);
    set(h, 29, sp + 0x50);
    set(h, 20, capacity);
    set(h, 21, src);
    set(h, 19, dst);
    set(h, 0, src);
    set(h, 1, capacity);
    trace_string_length(h);
    U bytes = x[0];
    if (bytes >= capacity)
        stop(h, 4, K(81263d8), bytes, 0);
    set(h, 22, bytes);
    set(h, 0, dst);
    set(h, 1, src);
    set(h, 2, bytes);
    copy_short(h, K(81263c4));
    U offset = bytes;
    set(h, 0, dst + bytes);
    set(h, 2, capacity - bytes);
    set(h, 1, 0);
    trace_leaf_enter(h, K(7fc0c80), K(81263d4));
    for (; capacity - offset >= 8; offset += 8)
        write_word(h, K(7fc0cfc), dst + offset, 8, 0);
    for (; offset < capacity; ++offset)
        write_word(h, K(7fc0d10), dst + offset, 1, 0);
    set(h, 2, 0);
    set(h, 3, dst + capacity);
    trace_return(h, K(7fc0d20), K(7fc0d24), K(81263d4));
    set(h, 0, dst);
    restore_caller(h, K(81263ec), sp + 0x50, 29);
    restore_caller(h, K(81263ec), sp + 0x58, 30);
    restore_caller(h, K(81263f0), sp + 0x40, 20);
    restore_caller(h, K(81263f0), sp + 0x48, 19);
    restore_caller(h, K(81263f4), sp + 0x30, 22);
    restore_caller(h, K(81263f4), sp + 0x38, 21);
    h->state.cpu.sp += 0x60;
    U next = cpu_action(h, 18, K(81263fc), UINT64_C(0xd65f0fff));
    if (next != lr)
        stop(h, 4, next, next, 0);
}

static void start_boot_trace(Context *h, U arg, U label, U clear_pc, U load_pc, U lr) {
    U *x = h->state.cpu.x;
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    for (unsigned i = 0; i < 4; ++i)
        write_word(h, clear_pc, arg + 8 * i, 8, 0);
    set(h, 1, label);
    set(h, 0, arg);
    set(h, 2, 32);
    set(h, 3, 32);
    trace_string_copy(h, load_pc);
    for (unsigned i = 0; i < 4; ++i)
        set(h, 1 + i, read_word(h, load_pc + 4 * (i / 2), arg + 8 * i, 8));
    set(h, 0, UINT64_C(0x7020010));
    set(h, 30, lr);
    h->result->stop = lr;
    set(h, 8, read_word(h, K(841b934), K(7a78dac), 1));
    compare(h, x[8], 1, 32);
    if (x[8] == 1)
        stop(h, 4, K(841b940), x[8], 0);
    set(h, 8, K(7a78000));
    set(h, 11, read_word(h, K(841b958), K(7a78db0), 4));
    compare(h, x[11], 255, 64);
    set(h, 9, x[11] > 255);
    set(h, 10, K(7a78000));
    write_word(h, K(841b968), K(7a78db4), 1, x[9]);
    if (x[11] > 255)
        return;
    set(h, 9, cpu_action(h, 8, K(841b974), UINT64_C(0xd538d089)));
    set(h, 10, read_word(h, K(841b978), x[9] + 0x1a0, 8));
    U number = read_word(h, K(841b97c), x[10], 2);
    set(h, 10, number & 0x8000 ? number | UINT64_C(0xffff0000) : number);
    set(h, 12, read_word(h, K(841b984), K(7a78db8), 4));
    compare(h, x[12], x[10], 32);
    if (x[12] != x[10])
        return;
    set(h, 10, K(ac10000));
    set(h, 11, x[10] + x[11] * 64);
    write_word(h, K(841b99c), x[11] + 0x30, 4, x[0]);
    set(h, 11, read_word(h, K(841b9a0), x[9] + 0x1a0, 8));
    set(h, 13, read_word(h, K(841b9a4), x[11] + 0x50, 8));
    set(h, 11, x[13]);
    h->result->stop = K(841b9ac);
}

static void finish_boot_trace(Context *h) {
    U *x = h->state.cpu.x;
    do {
        set(h, 12, cpu_action(h, 8, K(841b9ac), UINT64_C(0xd53be0cc)));
        set(h, 13, read_word(h, K(841b9b0), reg(h, 9, K(841b9b0)) + 0x1a0, 8));
        set(h, 13, read_word(h, K(841b9b4), x[13] + 0x50, 8));
        compare(h, x[13], reg(h, 11, K(841b9b8)), 64);
        if (x[13] == x[11])
            break;
        set(h, 11, x[13]);
    } while (1);
    set(h, 9, x[12] + x[11]);
    U global = reg(h, 8, K(841b9c4));
    set(h, 11, read_word(h, K(841b9c4), global + 0xdb0, 4));
    set(h, 10, reg(h, 10, K(841b9c8)) + x[11] * 64);
    write_word(h, K(841b9cc), x[10], 8, x[9]);
    for (unsigned i = 1; i <= 4; ++i) {
        U pc = K(841b9cc) + 4 * (i / 2);
        write_word(h, pc, x[10] + 8 * i, 8, reg(h, i, pc));
    }
    write_word(h, K(841b9d4), x[10] + 40, 8, 0);
    set(h, 9, (uint32_t)(x[11] + 1));
    write_word(h, K(841b9dc), global + 0xdb0, 4, x[9]);
    h->result->stop = reg(h, 30, K(841b9e0));
}

/* Context is owned by the caller of setjmp; it remains defined after a
 * longjmp. The pointer itself is never modified after setjmp. */
/* kernel_startup_bootstrap uses the linker section boundaries. Preserve
 * the compiler's 64-bit divisibility test and all live qsort arguments. */
static void prepare_startup_sort(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, K(814fab4));
    set(h, 30, cpu_action(h, 17, K(8730bb0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U frame = h->state.cpu.sp + 0x20;
    save_caller(h, K(8730bb8), frame, 29);
    save_caller(h, K(8730bb8), frame + 8, 30);
    set(h, 29, frame);
    set(h, 0, K(ac6f258));
    set(h, 8, K(ac7f728) - x[0]);
    set(h, 9, UINT64_C(0xaaaaaaaaaaaaaaab));
    U product = x[8] * x[9];
    set(h, 10, (product >> 3) | (product << 61));
    set(h, 11, UINT64_C(0x0aaaaaaaaaaaaaab));
    compare(h, x[10], x[11], 64);
    if (x[10] >= x[11]) {
        h->result->stop = K(8730c64);
        return;
    }
    set(h, 8, x[8] >> 3);
    set(h, 1, x[8] * x[9]);
    set(h, 16, K(8730f10));
    set(h, 17, 0xe4fe);
    sign_callback(h, K(8730c10));
    set(h, 3, x[16]);
    set(h, 2, 24);
    set(h, 30, K(8730c20));
    h->result->stop = K(84e57b0);
}

static void finish_startup_sort(Context *h) {
    U frame = h->state.cpu.sp + 0x20;
    set(h, 0, 3);
    restore_caller(h, K(8730c24), frame, 29);
    restore_caller(h, K(8730c24), frame + 8, 30);
    h->state.cpu.sp += 0x30;
    set(h, 30, cpu_action(h, 22, K(8730c2c), UINT64_C(0xd50323ff)));
    h->result->stop = K(8730c94);
}

static void startup_log(Context *h, U caller) {
    U *x = h->state.cpu.x;
    set(h, 30, caller);
    set(h, 30, cpu_action(h, 17, K(805340c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x50;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8053414), sp + 0x30, 20);
    save_caller(h, K(8053414), sp + 0x38, 19);
    save_caller(h, K(8053418), sp + 0x40, 29);
    save_caller(h, K(8053418), sp + 0x48, 30);
    set(h, 29, sp + 0x40);
    set(h, 8, read_word(h, K(8053428), K(ab4d000), 8));
    write_word(h, K(805342c), sp + 0x28, 8, x[8]);
    set(h, 20, K(abc8000));
    set(h, 8, read_word(h, K(8053434), K(abc8120), 4));
    compare(h, x[8], x[0], 32);
    if (x[8] < x[0]) {
        set(h, 19, x[0]);
        compare(h, x[0], 16, 32);
        if (x[0] <= 16) {
            set(h, 8, K(79d2f98));
            U label = read_word(h, K(8053454), x[8] + 8 * x[19], 8);
            start_boot_trace(h, sp, label, K(805345c), K(8053470), K(8053484));
            if (h->result->stop == K(841b9ac))
                finish_boot_trace(h);
            if (h->result->stop != K(8053484))
                stop(h, 4, h->result->stop, x[30], 0);
        }
        write_word(h, K(8053484), K(abc8120), 4, x[19]);
    }
    set(h, 8, read_word(h, K(8053488), sp + 0x28, 8));
    set(h, 9, read_word(h, K(8053494), K(ab4d000), 8));
    compare(h, x[9], x[8], 64);
    if (x[9] != x[8])
        stop(h, 4, K(80534b0), x[9], 8);
    restore_caller(h, K(80534a0), sp + 0x40, 29);
    restore_caller(h, K(80534a0), sp + 0x48, 30);
    restore_caller(h, K(80534a4), sp + 0x30, 20);
    restore_caller(h, K(80534a4), sp + 0x38, 19);
    h->state.cpu.sp += 0x50;
    U next = cpu_action(h, 18, K(80534ac), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

static void enter_startup_dispatch(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8730c94), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x40;
    U sp = h->state.cpu.sp;
    const unsigned pairs[8] = {24, 23, 22, 21, 20, 19, 29, 30};
    for (unsigned i = 0; i < 8; ++i)
        save_caller(h, K(8730c98) + 4 * (i / 2), sp + i * 8, pairs[i]);
    set(h, 29, sp + 0x30);
    set(h, 19, reg(h, 0, K(8730cac)));
    set(h, 21, K(ac15000));
    set(h, 22, read_word(h, K(8730cb4), x[21] + 0xb18, 8));
    set(h, 23, K(ac7f728));
    set(h, 20, K(7a92000));
}

static void dispatch_startup_record(Context *h) {
    U *x = h->state.cpu.x;
    U cursor = reg(h, 22, K(8730cc4));
    U end = reg(h, 23, K(8730cc4));
    compare(h, cursor, end, 64);
    h->result->stop = K(8730d00);
    if (cursor >= end)
        return;
    set(h, 8, read_word(h, K(8730ccc), cursor, 4));
    compare(h, x[8], reg(h, 19, K(8730cd0)), 32);
    if (x[8] > (uint32_t)x[19])
        return;
    set(h, 8, (uint32_t)(x[8] - 1));
    write_word(h, K(8730cdc), reg(h, 20, K(8730cdc)) + 0xe04, 4, x[8]);
    set(h, 0, read_word(h, K(8730ce0), cursor, 4));
    startup_log(h, K(8730ce8));
    set(h, 8, read_word(h, K(8730ce8), cursor + 8, 8));
    set(h, 0, read_word(h, K(8730ce8), cursor + 16, 8));
    set(h, 17, 0x2abe);
    U next = x[17];
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, 31, K(8730cf0), x[8], &next))
        stop(h, 3, K(8730cf0), UINT64_C(0xd73f0911), 0);
    h->result->actions++;
    set(h, 30, K(8730cf4));
    h->result->stop = next;
}

static void advance_startup_record(Context *h) {
    set(h, 22, reg(h, 22, K(8730cf4)) + 24);
    write_word(h, K(8730cf8), reg(h, 21, K(8730cf8)) + 0xb18, 8, h->state.cpu.x[22]);
    h->result->stop = K(8730cc4);
}

static void finish_startup_dispatch(Context *h) {
    set(h, 0, reg(h, 19, K(8730d00)));
    startup_log(h, K(8730d08));
    write_word(h, K(8730d08), reg(h, 20, K(8730d08)) + 0xe04, 4, reg(h, 19, K(8730d08)));
    U sp = h->state.cpu.sp;
    restore_caller(h, K(8730d0c), sp + 0x30, 29);
    restore_caller(h, K(8730d0c), sp + 0x38, 30);
    for (unsigned i = 0; i < 3; ++i) {
        U pc = K(8730d10) + 4 * i;
        U pair = sp + 0x20 - 16 * i;
        restore_caller(h, pc, pair, 20 + 2 * i);
        restore_caller(h, pc, pair + 8, 19 + 2 * i);
    }
    h->state.cpu.sp += 0x40;
    h->result->stop = cpu_action(h, 18, K(8730d1c), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}

#include "pmap_bootstrap_startup_tunable.inc"
#include "pmap_bootstrap_startup_stack.inc"
#include "pmap_bootstrap_startup_uuid.inc"
#include "pmap_bootstrap_startup_format.inc"
#include "pmap_bootstrap_startup_parameters.inc"
#include "pmap_bootstrap_startup_sfi.inc"

/* High half of the unsigned product, shared by the timeout scale
 * saturation and the legacy lock time conversion. */
static U startup_umulh(U a, U b) {
    U a0 = (uint32_t)a, a1 = a >> 32;
    U b0 = (uint32_t)b, b1 = b >> 32;
    U low = a0 * b0;
    U middle = a1 * b0 + (low >> 32);
    U carry = middle >> 32;
    middle = (uint32_t)middle + a0 * b1;
    return a1 * b1 + carry + (middle >> 32);
}

#include "pmap_bootstrap_startup_timeout.inc"
#include "pmap_bootstrap_startup_lock_timeout.inc"
#include "pmap_bootstrap_startup_compact.inc"
#include "pmap_bootstrap_startup_groups.inc"

/* Single boot CPU. Each LDADD consumes the old 32-bit counter and
 * publishes the increment on the same bus before any later instruction. */
static void startup_lock_add(Context *h, U pc, U address, unsigned dest, U value) {
    U prior = read_word(h, pc, address, 4);
    write_word(h, pc, address, 4, (uint32_t)(prior + value));
    set(h, dest, prior);
}

#include "pmap_bootstrap_startup_locks.inc"
#include "pmap_bootstrap_startup_lock_tail.inc"
#include "pmap_bootstrap_arm_timer.inc"
#include "pmap_bootstrap_arm_cpu.inc"
#include "pmap_bootstrap_arm_cache.inc"
#include "pmap_bootstrap_arm_cpu_tail.inc"
#include "pmap_bootstrap_arm_processor.inc"
#include "pmap_bootstrap_arm_processor_publish.inc"
#include "pmap_bootstrap_arm_running_timers.inc"
#include "pmap_bootstrap_arm_maxmem.inc"
#include "pmap_bootstrap_arm_vm_entry.inc"
#include "arm_vm_layout_queries.h"
#include "pmap_bootstrap_arm_macho_query.inc"
#include "pmap_bootstrap_arm_layout.inc"
#include "pmap_bootstrap_arm_fileset.inc"
#include "pmap_bootstrap_arm_protection.inc"
#include "pmap_bootstrap_arm_bootkc.inc"
#include "pmap_bootstrap_arm_vm_tail.inc"
#include "pmap_bootstrap_arm_debug.inc"
#include "pmap_bootstrap_pmap_entry.inc"
#include "pmap_bootstrap_pmap_data.inc"

/* The fourth startup record requests /defaults and a named property.
 * Both calls run on this stack via vm_pmap_bootstrap_dt_service. */
static void enter_dt_tunable(Context *h) {
    set(h, 30, cpu_action(h, 17, K(8730d20), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x70;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8730d28), sp + 0x50, 20);
    save_caller(h, K(8730d28), sp + 0x58, 19);
    save_caller(h, K(8730d2c), sp + 0x60, 29);
    save_caller(h, K(8730d2c), sp + 0x68, 30);
    set(h, 29, sp + 0x60);
    U spec = reg(h, 0, K(8730d34));
    set(h, 19, spec);
    write_word(h, K(8730d38), sp + 0x48, 8, 0);
    set(h, 1, read_word(h, K(8730d3c), spec, 8));
    set(h, 2, sp + 0x48);
    set(h, 0, 0);
    set(h, 30, K(8730d4c));
    h->result->stop = K(8700a50);
}

static void dt_tunable_property(Context *h) {
    U *x = h->state.cpu.x;
    U fp = reg(h, 29, K(8730d4c));
    compare(h, reg(h, 0, K(8730d4c)), 1, 32);
    if ((uint32_t)x[0] != 1)
        write_word(h, K(8730d54), fp - 0x18, 8, 0);
    U spec = reg(h, 19, K(8730d58));
    set(h, 8, read_word(h, K(8730d58), spec + 0x10, 1));
    if (x[8]) {
        h->result->stop = K(8730d60);
        return;
    }
    set(h, 20, 0);
    write_word(h, K(8730db0), fp - 0x20, 8, 0);
    set(h, 8, read_word(h, K(8730db4), spec + 0x28, 4));
    write_word(h, K(8730db8), fp - 0x28, 4, x[8]);
    set(h, 0, read_word(h, K(8730dbc), fp - 0x18, 8));
    if (!x[0]) {
        h->result->stop = K(8730e0c);
        return;
    }
    set(h, 1, read_word(h, K(8730dc4), spec + 8, 8));
    set(h, 4, read_word(h, K(8730dcc), K(7ad53d8), 8));
    set(h, 8, read_word(h, K(8730dd4), K(7ad53e8), 8));
    set(h, 5, x[8] - x[4]);
    set(h, 2, fp - 0x20);
    set(h, 3, fp - 0x28);
    set(h, 30, K(8730de8));
    h->result->stop = K(8700d6c);
}

static void finish_dt_tunable(Context *h, U entry) {
    U *x = h->state.cpu.x;
    U spec = reg(h, 19, entry);
    if (entry == K(8730de8)) {
        compare(h, reg(h, 0, entry), 1, 32);
        if ((uint32_t)x[0] == 1) {
            U fp = reg(h, 29, K(8730df0));
            U length = read_word(h, K(8730df0), fp - 0x28, 4);
            set(h, 2, (U)(int64_t)(int32_t)length);
            set(h, 8, read_word(h, K(8730df4), spec + 0x28, 4));
            compare(h, x[2], x[8], 32);
            if (length != x[8]) {
                h->result->stop = K(8730e58);
                return;
            }
            set(h, 0, read_word(h, K(8730e00), spec + 0x20, 8));
            set(h, 1, read_word(h, K(8730e04), fp - 0x20, 8));
            copy_short(h, K(8730e0c));
        }
    }
    set(h, 1, read_word(h, K(8730e0c), spec + 0x18, 8));
    set(h, 2, read_word(h, K(8730e0c), spec + 0x20, 8));
    set(h, 3, read_word(h, K(8730e10), spec + 0x28, 4));
    set(h, 8, read_word(h, K(8730e18), K(7ad5568), 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 4, 0);
    set(h, 30, K(8730e28));
    tunable_parser(h);
    if ((uint32_t)x[0]) {
        h->result->stop = K(8730e2c);
        return;
    }
    U sp = h->state.cpu.sp;
    restore_caller(h, K(8730e48), sp + 0x60, 29);
    restore_caller(h, K(8730e48), sp + 0x68, 30);
    restore_caller(h, K(8730e4c), sp + 0x50, 20);
    restore_caller(h, K(8730e4c), sp + 0x58, 19);
    h->state.cpu.sp += 0x70;
    h->result->stop = cpu_action(h, 18, K(8730e54), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}

/* smr_cpu_checkin_init_min_interval_us, inlined clock conversion.
 * Read the live rtc_sec_divisor between the two publications. */
static void startup_smr_interval(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, 5000);
    set(h, 9, K(abc8000));
    write_word(h, K(8730a9c), x[9] + 0xd0, 4, x[8]);
    set(h, 8, read_word(h, K(8730aa8), K(ab28000), 4));
    set(h, 9, UINT64_C(0x51eb851f));
    set(h, 8, (x[8] * x[9]) >> 38);
    set(h, 9, K(abc8000));
    write_word(h, K(8730ac0), x[9] + 0xd8, 8, x[8]);
    h->result->stop = reg(h, 30, K(8730ac4));
    h->result->returned = 1;
}

/* Per-CPU variables are addressed relative to the current logical CPU.
 * Early startup corrects each loader pointer by the boot CPU's offset. */
static void startup_percpu(Context *h) {
    U *x = h->state.cpu.x;
    U slot = reg(h, 0, K(872ce1c));
    set(h, 8, read_word(h, K(872ce1c), slot, 8));
    set(h, 9, cpu_action(h, 8, K(872ce20), UINT64_C(0xd538d089)));
    set(h, 9, read_word(h, K(872ce24), x[9] + 0x1a0, 8));
    U number = read_word(h, K(872ce28), x[9], 2);
    set(h, 9, (U)(int64_t)(int16_t)number);
    set(h, 8, x[8] - (x[9] << 14));
    write_word(h, K(872ce30), slot, 8, x[8]);
    h->result->stop = reg(h, 30, K(872ce34));
    h->result->returned = 1;
}

/* exclaves_check_sk consumes the copy published earlier in arm_init. */
static void startup_check_sk(Context *h) {
    U args = read_word(h, K(872d320), K(7ad54b0), 8);
    set(h, 8, read_word(h, K(872d324), args + 0xc0, 1));
    if (h->state.cpu.x[8]) {
        set(h, 8, 1);
        set(h, 9, K(aba5000));
        write_word(h, K(872d334), K(aba5da0), 4, 1);
    }
    h->result->stop = reg(h, 30, K(872d338));
    h->result->returned = 1;
}

/* PE_init_kprintf_config, pexpert/arm/pe_kprintf.c:37-55. */
static void startup_kprintf_config(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8738414));
    set(h, 30, cpu_action(h, 17, K(8738414), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(873841c), sp + 0x10, 29);
    save_caller(h, K(873841c), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 8, read_word(h, K(8738428), K(7ad54c8), 4));
    if (!x[8]) {
        set(h, 8, K(70afc81));
        set(h, 9, 0x26);
        write_word(h, K(873845c), sp, 8, x[8]);
        write_word(h, K(873845c), sp + 8, 8, x[9]);
        set(h, 0, K(70afc5a));
        set(h, 30, K(873846c));
        stop(h, 4, K(872d078), K(872d078), 0);
    }
    set(h, 8, read_word(h, K(8738434), K(7ad5578), 1));
    if (x[8] & 8) {
        set(h, 8, K(7ad5000));
        write_word(h, K(8738440), K(7ad54c0), 1, 0);
    }
    restore_caller(h, K(8738444), sp + 0x10, 29);
    restore_caller(h, K(8738444), sp + 0x18, 30);
    h->state.cpu.sp += 0x20;
    U next = cpu_action(h, 18, K(873844c), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->stop = next;
    h->result->returned = 1;
}

/* arm_init_sptm.c: the two live arguments at the call to arm_vm_init. */
static void arm_vm_call(Context *h) {
    cpu_action(h, 34, K(814fb4c), UINT64_C(0xd500419f));
    set(h, 1, K(79d89e8));
    set(h, 0, reg(h, 19, K(814fb58)));
    set(h, 30, K(814fb60));
    h->result->stop = K(814fedc);
}

typedef void (*StartupHandler)(Context *);

static StartupHandler startup_handler(U entry) {
    switch (entry) {
    case K(807ab04): return arm_timer_call_init;
    case K(8152fbc): return arm_cpu_init;
    case K(8153034): return arm_cpu_id;
    case K(8154464): return arm_cache_init;
    case K(81544fc): return arm_cache_geometry;
    case K(8153064): return arm_cpu_after_cache;
    case K(81679ac): return arm_cpu_tail;
    case K(81679c8): return arm_cpu_tail_modes;
    case K(81679e0): return arm_cpu_tail_enable;
    case K(8038514): return arm_processor_bootstrap;
    case K(8043138): return arm_first_load_average;
    case K(8038900): return arm_running_timers;
    case K(8038a50): return arm_processor_daif;
    case K(8038a54): return arm_processor_publish;
    case K(814fac0): return arm_maxmem;
    case K(814faf8): return arm_maxmem_after_default;
    case K(814fb14): return arm_maxmem_finish;
    case K(8701ae0): return arm_maxmem_default;
    case K(8701b20): return arm_maxmem_default_lookup;
    case K(8701b50): return arm_maxmem_default_property;
    case K(8701b7c): return arm_maxmem_default_iokit;
    case K(8701b94): return arm_maxmem_default_copied;
    case K(814fb4c): return arm_vm_call;
    case K(814fedc): return arm_vm_entry;
    case K(8150028): return arm_kernel_layout;
    case K(8150950): return arm_fileset;
    case K(8150cb0): return arm_publish_layout;
    case K(8151668): return arm_protection;
    case K(815177c): return arm_protection_lookup;
    case K(81517ac): return arm_protection_trust;
    case K(8151884): return arm_protection_aux;
    case K(81518b0): return arm_protection_aux_header;
    case K(8150e04): return arm_bootkc;
    case K(8150e38): return arm_bootkc_lookup;
    case K(8150e94): return arm_bootkc_result;
    case K(8150f60): return arm_vm_tail;
    case K(7fc0a50): return arm_debug_copy;
    case K(81510e0): return arm_debug_images;
    case K(8141acc): return pmap_bootstrap_entry;
    case K(8141be0): return pmap_bootstrap_data;
    case K(8730cf4): return advance_startup_record;
    case K(8730d00): return finish_startup_dispatch;
    case K(8730e98): return startup_tunable;
    case K(8730a90): return startup_smr_interval;
    case K(872ce18): return startup_percpu;
    case K(8052c14): return startup_stack;
    case K(872ceb0): return startup_uuid;
    case K(8497994): return startup_snprintf;
    case K(84979dc): return finish_uuid_format;
    case K(872cf1c): return finish_panic_init;
    case K(8730d20): return enter_dt_tunable;
    case K(8730d4c): return dt_tunable_property;
    case K(87324fc): return startup_zone_tunables;
    case K(873090c): return startup_sfi;
    case K(872d318): return startup_check_sk;
    case K(84156d4): return startup_parse_bsd_args;
    case K(87309b8): return startup_late_register;
    case K(8738414): return startup_kprintf_config;
    case K(8033060): return startup_timeout_names;
    case K(80332e4): return timeout_lookup_chosen;
    case K(8033304): return timeout_defaults;
    case K(8033524): return timeout_base_scale;
    case K(8033570): return timeout_chosen_scale;
    case K(8736b94): return startup_lock_timeout;
    case K(872ff20): return startup_lock_defaults;
    case K(872fef0): return startup_lock_attr;
    case K(872ffa0): return startup_lock_group;
    case K(7ffd990): return startup_compact_table_lock;
    case K(8730360): return startup_mutex;
    case K(87303b4): return startup_rw;
    case K(873043c): return startup_spin;
    case K(8730490): return startup_simple;
    case K(87304b0): return startup_ticket;
    case K(873169c): return startup_lock_single;
    case K(87334ac): return startup_lock_arrays;
    case K(805098c): return startup_lock_master;
    default: return NULL;
    }
}

static void execute(Context *h, U entry, int follow_tunables, StartupHandler handler) {
    if (!setjmp(h->fault)) {
        for (unsigned j = 0; j < 31; j++) {
            if (((h->state.cpu.known_mask >> j) & 1) != (h->state.origin[j] == 0))
                stop(h, 5, entry, j, 8);
        }
        if (!h->state.cpu.sp_known)
            stop(h, 5, entry, 31, 8);
        if (handler) {
            handler(h);
            return;
        }
        if (entry == K(814fab4) || entry == K(814fab8) || entry == K(814fabc)) {
            const U targets[] = {K(807ab04), K(8152fbc), K(8038514)};
            set(h, 30, entry + 4);
            h->result->stop = targets[(entry - K(814fab4)) / 4];
            return;
        }
        if (entry == K(7fc5a44)) {
            set_current_thread(h);
            return;
        }
        /* Last definitions retained in the arm_init caller's registers. */
        if (entry == K(814f75c)) {
            set(h, 21, K(ab28000));
            h->result->stop = K(814f764);
            return;
        }
        if (entry == K(814f86c)) {
            set(h, 20, K(7ad5000));
            h->result->stop = K(814f870);
            return;
        }
        if (entry == K(814f96c)) {
            set(h, 22, 1);
            h->result->stop = K(814f970);
            return;
        }
        if (entry == K(814fa50)) {
            register_timebase(h);
            return;
        }
        if (entry == K(814fa7c)) {
            start_boot_trace(h, h->state.cpu.sp + 0x40, K(705b567), K(814fa80),
                             K(814fa9c), K(814fab0));
            if (h->result->stop == K(841b9ac))
                finish_boot_trace(h);
            return;
        }
        if (entry == K(841b9ac)) {
            finish_boot_trace(h);
            return;
        }
        if (entry == K(814fab0)) {
            prepare_startup_sort(h);
            return;
        }
        if (entry == K(8730c20)) {
            finish_startup_sort(h);
            return;
        }
        if (entry == K(8730c94) || entry == K(8730cc4)) {
            if (entry == K(8730c94))
                enter_startup_dispatch(h);
            for (;;) {
                dispatch_startup_record(h);
                if (!follow_tunables || h->result->stop != K(8730e98))
                    return;
                startup_tunable(h);
                if (h->result->stop != K(8730cf4))
                    return;
                advance_startup_record(h);
                h->result->returned = 0;
            }
        }
        if (entry == K(8730de8) || entry == K(8730e0c)) {
            finish_dt_tunable(h, entry);
            return;
        }
        if (entry == K(814f9fc)) {
            publish_boot_thread(h);
            return;
        }
        if (entry == K(814f984))
            select_boot_cpu(h);
        if (entry == K(814f984) || entry == K(814f9a4)) {
            publish_boot_cpu_entry(h);
            return;
        }
        if (entry == K(7fc0c20))
            zero_and_publish(h);
        else if (entry == K(8726c8c))
            run(h);
        if (entry != K(814ed38)) {
            if (entry != K(8726880))
                boot_cpu(h);
            publish_cpu_buffers(h);
        }
        enter_cpu_index_lookup(h);
    }
}

static int run_reference(
    const pmap_bootstrap_dt_bus *bus, U entry,
    const pmap_bootstrap_dt_state *input, pmap_bootstrap_phystokv_result *result,
    pmap_bootstrap_dt_state *out, int follow_tunables) {
    if (!result)
        return 4;
    memset(result, 0, sizeof(*result));
    Context h = {.bus = bus, .result = result};
    if (input)
        h.state = *input;
    StartupHandler handler = startup_handler(entry);
    if (!input || (!handler && entry != K(8726c8c) && entry != K(7fc0c20) && entry != K(814cc1c) &&
                   entry != K(8726880) && entry != K(814ed38) &&
                   entry != K(814f984) && entry != K(814f9a4) && entry != K(814f9fc) &&
                   entry != K(814f75c) && entry != K(814f86c) &&
                   entry != K(814f96c) && entry != K(814fa50) &&
                   entry != K(814fa7c) && entry != K(841b9ac) && entry != K(7fc5a44) &&
                   entry != K(814fab0) && entry != K(814fab4) && entry != K(814fab8) &&
                   entry != K(814fabc) && entry != K(8730c20) &&
                   entry != K(8730c94) && entry != K(8730cc4) &&
                   entry != K(8730de8) && entry != K(8730e0c))) {
        result->status = 4;
        result->stop = result->missing = entry;
    } else {
        execute(&h, entry, follow_tunables, handler);
    }
    h.state.cpu.q_known = (h.state.q_known_mask == UINT64_C(0xffffffff));
    if (out)
        *out = h.state;
    return (int)result->status;
}

int vm_pmap_bootstrap_phystokv_reference(
    const pmap_bootstrap_dt_bus *bus, U entry,
    const pmap_bootstrap_dt_state *input, pmap_bootstrap_phystokv_result *result,
    pmap_bootstrap_dt_state *out) {
    return run_reference(bus, entry, input, result, out, 0);
}

int vm_pmap_bootstrap_follow_tunables(
    const pmap_bootstrap_dt_bus *bus, U entry,
    const pmap_bootstrap_dt_state *input, pmap_bootstrap_phystokv_result *result,
    pmap_bootstrap_dt_state *out) {
    return run_reference(bus, entry, input, result, out, 1);
}
