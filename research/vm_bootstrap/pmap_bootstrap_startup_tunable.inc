#ifndef PMAP_BOOTSTRAP_STARTUP_TUNABLE_INC
#define PMAP_BOOTSTRAP_STARTUP_TUNABLE_INC

/* Nonmatching command-line tokens use the scalar PE parser. A string
 * tunable tail-calls it after restoring the callback's own caller. */

/* Scalar arm of the actual strncmp@7FC6950, not a host string operation. */
static void tunable_compare_name(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(7fc6950), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(7fc6954), sp, 29);
    save_caller(h, K(7fc6954), sp + 8, 30);
    set(h, 29, sp);
    set(h, 3, 0);
    if (reg(h, 2, K(7fc6960))) {
        for (;;) {
            U alignment = reg(h, 0, K(7fc6964)) & 15;
            h->state.cpu.nzcv = alignment ? 0 : 4;
            h->state.cpu.nzcv_known = 1;
            if (!alignment)
                stop(h, 3, K(7fc6994), UINT64_C(0xf2400c3f), 0);
            U first = read_word(h, K(7fc696c), x[0], 1);
            set(h, 4, first);
            set(h, 0, x[0] + 1);
            U second = read_word(h, K(7fc6970), reg(h, 1, K(7fc6970)), 1);
            set(h, 5, second);
            set(h, 1, x[1] + 1);
            set(h, 3, first - second);
            compare(h, first, second, 64);
            if (h->state.cpu.nzcv & 4)
                compare(h, first, 0, 32);
            else
                h->state.cpu.nzcv = 4; /* CCMP ..., #4, EQ */
            if (h->state.cpu.nzcv & 4)
                break;
            U count = x[2];
            set(h, 2, count - 1);
            compare(h, count, 1, 64);
            if (!x[2])
                break;
        }
    }
    set(h, 0, x[3]);
    trace_return(h, K(7fc698c), K(7fc6990), K(870146c));
}

static void tunable_parser(Context *h) {
    U *x = h->state.cpu.x;
    U return_pc = reg(h, 30, K(870136c));
    set(h, 30, cpu_action(h, 17, K(870136c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x80;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 28 - 2 * i;
        save_caller(h, K(8701374) + 4 * i, sp + 0x20 + 16 * i, first);
        save_caller(h, K(8701374) + 4 * i, sp + 0x28 + 16 * i, first - 1);
    }
    save_caller(h, K(8701388), sp + 0x70, 29);
    save_caller(h, K(8701388), sp + 0x78, 30);
    set(h, 29, sp + 0x70);
    set(h, 25, 0);
    write_word(h, K(8701394), sp + 0x18, 8, 0);
    compare(h, reg(h, 3, K(8701398)), UINT32_MAX, 32); /* CMN W3,#1 */
    if ((uint32_t)x[3] == UINT32_MAX)
        goto parser_return;
    set(h, 23, reg(h, 0, K(87013a0)));
    set(h, 21, read_word(h, K(87013a4), x[0], 1));
    if (!x[21])
        goto parser_return;
    set(h, 20, x[3]);
    set(h, 22, reg(h, 1, K(87013b0)));
    for (;;) {
        compare(h, x[21], 9, 32);
        if (x[21] != 9) {
            compare(h, x[21], 0x20, 32);
            if (x[21] != 0x20)
                break;
        }
        U next = x[23] + 1;
        set(h, 21, read_word(h, K(87013b8), next, 1));
        set(h, 23, next);
    }
    if (!x[21]) {
        set(h, 25, 0);
        goto parser_return;
    }
    write_word(h, K(87013f8), sp + 0xc, 4, reg(h, 4, K(87013f8)));
    write_word(h, K(87013fc), sp + 0x10, 8, reg(h, 2, K(87013fc)));
    set(h, 25, 0);
    set(h, 8, (uint32_t)(x[20] - 1));
    write_word(h, K(8701408), sp, 8, x[8]);
    set(h, 27, 1);
    set(h, 9, UINT64_C(0x2000000100000201));
    set(h, 24, UINT64_C(0x0000000100000201));
    for (;;) {
        set(h, 26, 0);
        set(h, 19, x[23] + 1);
        set(h, 28, x[21]);
        for (;;) {
            compare(h, x[28], 0x3d, 32);
            if ((uint32_t)x[28] <= 0x3d) {
                set(h, 8, (uint32_t)x[28]);
                set(h, 8, x[27] << (x[8] & 63));
                U bits = x[8] & x[9];
                h->state.cpu.nzcv = (bits >> 63 ? 8 : 0) | (!bits ? 4 : 0);
                h->state.cpu.nzcv_known = 1;
                if (bits)
                    break;
            }
            set(h, 8, x[23] + x[26]);
            set(h, 28, read_word(h, K(8701438), x[8] + 1, 1));
            set(h, 26, x[26] + 1);
            set(h, 19, x[19] + 1);
        }
        set(h, 0, x[23]);
        set(h, 1, x[22]);
        set(h, 2, x[26]);
        set(h, 30, K(870146c));
        tunable_compare_name(h);
        if (!(uint32_t)x[0])
            stop(h, 3, K(8701470), UINT64_C(0xaa1603e0), 0);
        set(h, 9, UINT64_C(0x2000000100000201));
        for (;;) {
            set(h, 21, read_word(h, K(8701630), x[23], 1));
            compare(h, x[21], 0x20, 32);
            set(h, 8, x[27] << (x[21] & 63));
            set(h, 8, x[8] & x[24]);
            if (!(h->state.cpu.nzcv & 2) || (h->state.cpu.nzcv & 4))
                compare(h, x[8], 0, 64);
            else
                h->state.cpu.nzcv = 4; /* CCMP ..., #4, LS */
            if (!(h->state.cpu.nzcv & 4))
                break;
            set(h, 23, x[23] + 1);
        }
        for (;;) {
            compare(h, x[21], 9, 32);
            if (x[21] != 9) {
                compare(h, x[21], 0x20, 32);
                if (x[21] != 0x20)
                    break;
            }
            U next = x[23] + 1;
            set(h, 21, read_word(h, K(870164c), next, 1));
            set(h, 23, next);
        }
        if (!x[21])
            break;
    }
parser_return:
    set(h, 0, x[25]);
    restore_caller(h, K(87013d8), sp + 0x70, 29);
    restore_caller(h, K(87013d8), sp + 0x78, 30);
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 20 + 2 * i;
        restore_caller(h, K(87013dc) + 4 * i, sp + 0x60 - 16 * i, first);
        restore_caller(h, K(87013dc) + 4 * i, sp + 0x68 - 16 * i, first - 1);
    }
    h->state.cpu.sp += 0x80;
    U next = cpu_action(h, 18, K(87013f4), UINT64_C(0xd65f0fff));
    if (next != return_pc)
        stop(h, 4, next, next, 0);
}

static void startup_tunable(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8730e98), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8730e9c), sp, 20);
    save_caller(h, K(8730e9c), sp + 8, 19);
    save_caller(h, K(8730ea0), sp + 0x10, 29);
    save_caller(h, K(8730ea0), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 19, reg(h, 0, K(8730ea8)));
    set(h, 8, read_word(h, K(8730eac), x[0] + 0x15, 1));
    U name = read_word(h, K(8730eb0), x[0], 8);
    U variable = read_word(h, K(8730eb0), x[0] + 8, 8);
    set(h, 1, name);
    set(h, 2, variable);
    set(h, 3, read_word(h, K(8730eb4), x[0] + 0x10, 4));
    set(h, 9, K(7ad5000));
    set(h, 9, read_word(h, K(8730ebc), x[9] + 0x568, 8));
    set(h, 0, x[9] + 0x6c);
    if ((uint32_t)x[8]) {
        set(h, 4, 1);
        restore_caller(h, K(8730ecc), sp + 0x10, 29);
        restore_caller(h, K(8730ecc), sp + 0x18, 30);
        restore_caller(h, K(8730ed0), sp, 20);
        restore_caller(h, K(8730ed0), sp + 8, 19);
        h->state.cpu.sp += 0x20;
        U next = cpu_action(h, 22, K(8730ed4), UINT64_C(0xd50323ff));
        set(h, 30, next);
        tunable_parser(h);
        h->result->value = x[0];
        h->result->stop = next;
        h->result->returned = 1;
        return;
    }
    set(h, 4, 0);
    set(h, 30, K(8730ee4));
    tunable_parser(h);
    if ((uint32_t)x[0])
        stop(h, 3, K(8730ee8), UINT64_C(0x39405268), 0);
    restore_caller(h, K(8730f04), sp + 0x10, 29);
    restore_caller(h, K(8730f04), sp + 0x18, 30);
    restore_caller(h, K(8730f08), sp, 20);
    restore_caller(h, K(8730f08), sp + 8, 19);
    h->state.cpu.sp += 0x20;
    U next = cpu_action(h, 18, K(8730f0c), UINT64_C(0xd65f0fff));
    if (next != K(8730cf4))
        stop(h, 4, next, next, 0);
    h->result->value = x[0];
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
