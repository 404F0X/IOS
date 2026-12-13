#ifndef PMAP_BOOTSTRAP_STARTUP_TIMEOUT_INC
#define PMAP_BOOTSTRAP_STARTUP_TIMEOUT_INC

/* machine_timeout_init_with_suffix, osfmk/kern/machine.c:1305-1495.
 * The caller and each SecureDT service exchange the same live frame. */
static void startup_call_probe(Context *h, U pc) {
    U pointer = reg(h, 16, pc);
    U next = reg(h, 17, pc);
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, 31, pc, pointer, &next))
        stop(h, 3, pc, UINT64_C(0xd73f0a11), 0);
    h->result->actions++;
    set(h, 30, pc + 4);
    if (next != K(8724e98))
        stop(h, 4, next, next, 0);
}

#include "pmap_bootstrap_startup_strings.inc"
#include "pmap_bootstrap_startup_timeout_names.inc"

static void timeout_lookup_chosen(Context *h) {
    U fp = reg(h, 29, K(80332e4));
    compare(h, reg(h, 0, K(80332e4)), 1, 32);
    if (!(h->state.cpu.nzcv & 4))
        write_word(h, K(80332ec), fp - 0x60, 8, 0);
    set(h, 1, K(704f326));
    set(h, 2, fp - 0x68);
    set(h, 0, 0);
    set(h, 30, K(8033304));
    h->result->stop = K(8700a50);
}

static void timeout_parse_arg(Context *h, U load_pc, U name, U lr) {
    set(h, 8, read_word(h, load_pc, K(7ad5568), 8));
    set(h, 0, h->state.cpu.x[8] + 0x6c);
    set(h, 1, name);
    set(h, 2, reg(h, 29, load_pc) - 0x80);
    set(h, 3, 8);
    set(h, 4, 0);
    set(h, 30, lr);
    tunable_parser(h);
}

static void timeout_global_property(Context *h, U pc, unsigned node) {
    U *x = h->state.cpu.x;
    set(h, 4, read_word(h, pc, reg(h, 27, pc) + 0x3d8, 8));
    set(h, 8, read_word(h, pc + 4, reg(h, 28, pc + 4) + 0x3e8, 8));
    set(h, 5, x[8] - x[4]);
    set(h, 1, K(704f4aa));
    set(h, 2, reg(h, 29, pc + 20) - 0x88);
    set(h, 3, x[29] - 0x8c);
    set(h, 0, reg(h, node, pc + 28));
    set(h, 30, pc + 36);
    h->result->stop = K(8700d6c);
}

static void timeout_publish(Context *h) {
    U *x = h->state.cpu.x;
    U fp = reg(h, 29, K(80335e4));
    set(h, 15, read_word(h, K(80335e4), fp - 0xa0, 8));
    set(h, 14, read_word(h, K(80335e4), fp - 0x98, 8));
    set(h, 9, read_word(h, K(80335e8), fp - 0xa4, 4));
    set(h, 9, (uint32_t)(x[9] | reg(h, 19, K(80335ec))));
    set(h, 8, x[8] * reg(h, 20, K(80335f0)));
    compare(h, reg(h, 23, K(80335f4)), 0, 64);
    set(h, 10, x[23] != 0);
    set(h, 9, x[9] & x[10]);
    compare(h, x[9], 1, 32);
    if (x[9] == 1) {
        set(h, 9, read_word(h, K(8033608), x[14] + 0x10, 8));
        if (!x[9])
            stop(h, 4, K(8033618), K(8033618), 0);
        set(h, 9, x[23] / x[9]);
        compare(h, x[9], 0, 64);
        set(h, 23, x[9] ? x[9] : 1);
    }
    set(h, 9, x[23] * x[8]);
    set(h, 8, startup_umulh(x[23], x[8]));
    compare(h, 0, x[8], 64);
    set(h, 8, x[8] ? UINT64_MAX : x[9]);
    set(h, 9, read_word(h, K(80336a0), x[14], 8));
    write_word(h, K(80336a4), x[9], 8, x[8]);
    h->state.cpu.sp = x[15];
    set(h, 8, read_word(h, K(80336ac), fp - 0x58, 8));
    set(h, 9, read_word(h, K(80336b8), K(ab4d000), 8));
    compare(h, x[9], x[8], 64);
    if (x[8] != x[9]) {
        set(h, 30, K(80336f0));
        stop(h, 4, K(7fc826c), K(7fc826c), 0);
    }
    h->state.cpu.sp = fp - 0x50;
    U sp = h->state.cpu.sp;
    restore_caller(h, K(80336c8), sp + 0x50, 29);
    restore_caller(h, K(80336c8), sp + 0x58, 30);
    for (unsigned i = 0; i < 5; ++i) {
        U pc = K(80336cc) + i * 4;
        U slot = sp + 0x40 - i * 16;
        restore_caller(h, pc, slot, 20 + 2 * i);
        restore_caller(h, pc, slot + 8, 19 + 2 * i);
    }
    h->state.cpu.sp += 0x60;
    h->result->stop = cpu_action(h, 18, K(80336e0), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}

/* This tree has no per-node timeout properties. Preserve the exact
 * alternative entry when a lookup succeeds on a different tree. */
static void timeout_defaults(Context *h) {
    U *x = h->state.cpu.x;
    U fp = reg(h, 29, K(8033308));
    compare(h, reg(h, 0, K(8033304)), 1, 32);
    set(h, 8, read_word(h, K(8033308), fp - 0x98, 8));
    if (!(h->state.cpu.nzcv & 4))
        write_word(h, K(8033310), fp - 0x68, 8, 0);
    set(h, 26, read_word(h, K(8033314), x[8] + 8, 8));
    write_word(h, K(8033318), fp - 0x70, 8, 0);
    set(h, 8, 8);
    write_word(h, K(8033320), fp - 0x74, 4, x[8]);
    set(h, 24, read_word(h, K(8033324), fp - 0x60, 8));
    set(h, 27, K(7ad5000));
    set(h, 28, K(7ad5000));
    if (x[24])
        stop(h, 4, K(8033334), K(8033334), 0);
    set(h, 19, 0);
    set(h, 25, read_word(h, K(8033384), fp - 0x68, 8));
    if (x[25])
        stop(h, 4, K(803338c), K(803338c), 0);
    write_word(h, K(80333cc), fp - 0xb0, 8, reg(h, 20, K(80333cc)));
    set(h, 20, x[28]);
    set(h, 28, x[27]);
    write_word(h, K(80333d8), fp - 0xa4, 4, x[19]);
    write_word(h, K(80333dc), fp - 0x80, 8, 0);
    set(h, 27, 8);
    timeout_parse_arg(h, K(80333e4), reg(h, 23, K(80333f4)), K(8033404));
    set(h, 8, read_word(h, K(8033404), fp - 0x80, 8));
    compare(h, x[0], 0, 32);
    set(h, 19, (uint32_t)x[0] != 0);
    set(h, 23, x[19] ? x[8] : x[26]);
    write_word(h, K(8033414), fp - 0x88, 8, 0);
    write_word(h, K(8033418), fp - 0x8c, 4, x[27]);
    set(h, 26, 1);
    set(h, 27, x[28]);
    set(h, 28, x[20]);
    timeout_parse_arg(h, K(80334c8), reg(h, 22, K(80334d4)), K(80334e4));
    set(h, 8, read_word(h, K(80334e4), fp - 0x80, 8));
    compare(h, x[0], 0, 32);
    set(h, 20, (uint32_t)x[0] ? x[8] : x[26]);
    set(h, 22, K(abc7000));
    set(h, 8, read_word(h, K(80334f4), x[22] + 0x948, 1));
    set(h, 21, K(abc7000));
    if (x[8] & 1) {
        set(h, 8, read_word(h, K(80335e0), x[21] + 0x950, 8));
        timeout_publish(h);
        return;
    }
    timeout_global_property(h, K(8033500), 24);
}

static void timeout_store_scale(Context *h, U pc, U value) {
    write_word(h, pc, reg(h, 21, pc) + 0x950, 8, value);
    set(h, 8, 1);
    write_word(h, pc + 8, reg(h, 22, pc + 8) + 0x948, 1, 1);
}

static void timeout_property_result(Context *h, U pc, U invalid) {
    U *x = h->state.cpu.x;
    compare(h, reg(h, 0, pc), 1, 32);
    if (!(h->state.cpu.nzcv & 4))
        return;
    set(h, 8, read_word(h, pc + 8, reg(h, 29, pc + 8) - 0x8c, 4));
    compare(h, x[8], 4, 32);
    if (x[8] != 4)
        stop(h, 4, invalid, invalid, 0);
    set(h, 8, read_word(h, pc + 20, x[29] - 0x88, 8));
    set(h, 8, read_word(h, pc + 24, x[8], 4));
    timeout_store_scale(h, pc + 28, x[8]);
}

static void timeout_base_scale(Context *h) {
    timeout_property_result(h, K(8033524), K(80337c8));
    timeout_global_property(h, K(803354c), 25);
}

static void timeout_chosen_scale(Context *h) {
    U *x = h->state.cpu.x;
    timeout_property_result(h, K(8033570), K(80337f8));
    timeout_parse_arg(h, K(803359c), K(704f56a), K(80335bc));
    if ((uint32_t)x[0]) {
        set(h, 8, read_word(h, K(80335c0), reg(h, 29, K(80335c0)) - 0x80, 8));
        timeout_store_scale(h, K(80335c4), x[8]);
    } else {
        set(h, 8, read_word(h, K(80335d4), reg(h, 22, K(80335d4)) + 0x948, 1));
        compare(h, x[8], 1, 32);
        if (x[8] != 1) {
            set(h, 8, 1);
            timeout_publish(h);
            return;
        }
    }
    set(h, 8, read_word(h, K(80335e0), reg(h, 21, K(80335e0)) + 0x950, 8));
    timeout_publish(h);
}
#endif
