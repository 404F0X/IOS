#ifndef PMAP_BOOTSTRAP_STARTUP_PARAMETERS_INC
#define PMAP_BOOTSTRAP_STARTUP_PARAMETERS_INC

/* Normal startup callbacks. The shared target parser consumes the live
 * BootArgs; it supplies each real return value. All caller spills retain
 * their typed origins. Public source names: zone_tunables_fixup and
 * parse_bsd_args. */
static void startup_zone_tunables(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(87324fc));
    set(h, 30, cpu_action(h, 17, K(87324fc), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8732504), sp + 0x10, 20);
    save_caller(h, K(8732504), sp + 0x18, 19);
    save_caller(h, K(8732508), sp + 0x20, 29);
    save_caller(h, K(8732508), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    write_word(h, K(8732510), sp + 0xc, 4, 0);
    set(h, 8, K(ab2e000));
    set(h, 9, read_word(h, K(8732518), x[8] + 0x26c, 4));
    set(h, 9, (uint32_t)(x[9] - 0x65));
    /* CMN W9,#0x65: subtraction of -0x65 has identical 32-bit NZCV. */
    compare(h, x[9], UINT32_C(0xffffff9b), 32);
    if (!(h->state.cpu.nzcv & 2) || (h->state.cpu.nzcv & 4)) {
        set(h, 9, 0x5f);
        write_word(h, K(873252c), x[8] + 0x26c, 4, x[9]);
    }
    set(h, 19, K(7ad5000));
    set(h, 8, read_word(h, K(8732534), x[19] + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(7052855));
    set(h, 2, sp + 0xc);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(8732554));
    tunable_parser(h);
    set(h, 8, read_word(h, K(8732554), sp + 0xc, 4));
    compare(h, reg(h, 0, K(8732558)), 0, 32);
    if (!(h->state.cpu.nzcv & 4))
        compare(h, x[8], UINT32_MAX, 32); /* CCMN W8,#1,#0,NE */
    else
        h->state.cpu.nzcv = 0;
    if (h->state.cpu.nzcv & 4) {
        set(h, 8, read_word(h, K(8732564), reg(h, 19, K(8732564)) + 0x568, 8));
        set(h, 0, x[8] + 0x6c);
        set(h, 1, K(7052859));
        set(h, 2, 0);
        set(h, 3, 0);
        set(h, 4, 0);
        set(h, 30, K(8732584));
        tunable_parser(h);
        if (!(uint32_t)reg(h, 0, K(8732584))) {
            set(h, 8, UINT32_MAX);
            set(h, 9, K(79d3000));
            write_word(h, K(8732590), x[9] + 0xa90, 4, x[8]);
        }
    }
    restore_caller(h, K(8732594), sp + 0x20, 29);
    restore_caller(h, K(8732594), sp + 0x28, 30);
    restore_caller(h, K(8732598), sp + 0x10, 20);
    restore_caller(h, K(8732598), sp + 0x18, 19);
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(87325a0), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(87325a0));
    h->result->stop = next;
    h->result->returned = 1;
}

static void startup_parse_bsd_args(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(84156d4));
    set(h, 30, cpu_action(h, 17, K(84156d4), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    U sp = h->state.cpu.sp;
    save_caller(h, K(84156dc), sp + 0x40, 20);
    save_caller(h, K(84156dc), sp + 0x48, 19);
    save_caller(h, K(84156e0), sp + 0x50, 29);
    save_caller(h, K(84156e0), sp + 0x58, 30);
    set(h, 29, sp + 0x50);
    set(h, 8, K(ab4d000));
    set(h, 8, read_word(h, K(84156f0), x[8], 8));
    write_word(h, K(84156f4), x[29] - 0x18, 8, x[8]);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    for (unsigned i = 0; i < 4; ++i)
        write_word(h, K(84156fc), sp + 0x10 + 8 * i, 8, 0);
    write_word(h, K(8415700), sp, 8, 0);
    write_word(h, K(8415700), sp + 8, 8, 0);
    set(h, 19, K(7ad5000));
    set(h, 8, read_word(h, K(8415708), x[19] + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(70aae1b));
    set(h, 2, sp);
    set(h, 3, 0x30);
    set(h, 4, 0);
    set(h, 30, K(8415728));
    tunable_parser(h);
    set(h, 20, K(7a7f000));
    if ((uint32_t)reg(h, 0, K(841572c))) {
        set(h, 8, read_word(h, K(8415730), x[20] + 0x640, 4));
        set(h, 8, (uint32_t)x[8] | 2);
        write_word(h, K(8415738), x[20] + 0x640, 4, x[8]);
    }
    set(h, 8, read_word(h, K(841573c), reg(h, 19, K(841573c)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(70868fa));
    set(h, 2, sp);
    set(h, 3, 0x30);
    set(h, 4, 0);
    set(h, 30, K(841575c));
    tunable_parser(h);
    if ((uint32_t)reg(h, 0, K(841575c))) {
        set(h, 8, read_word(h, K(8415760), reg(h, 20, K(8415760)) + 0x640, 4));
        set(h, 8, (uint32_t)x[8] | 0x100);
        write_word(h, K(8415768), x[20] + 0x640, 4, x[8]);
    }
    set(h, 8, read_word(h, K(841576c), reg(h, 19, K(841576c)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(70868fd));
    set(h, 2, K(ab9a0a8));
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(8415790));
    tunable_parser(h);
    if ((uint32_t)reg(h, 0, K(8415790))) {
        set(h, 8, 1);
        set(h, 9, K(ab9a000));
        write_word(h, K(841579c), x[9] + 0xac, 4, x[8]);
    }
    set(h, 8, read_word(h, K(84157a0), reg(h, 19, K(84157a0)) + 0x568, 8));
    if (x[8]) {
        set(h, 9, read_word(h, K(84157a8), x[8], 2));
        compare(h, x[9], 2, 32);
        if (h->state.cpu.nzcv & 2) {
            set(h, 8, read_word(h, K(84157b4), x[8] + 0x470, 4));
            set(h, 8, x[8] & 1);
        } else {
            set(h, 8, 0);
        }
    }
    set(h, 9, K(ab9a000));
    write_word(h, K(84157c8), x[9] + 0x87c, 4, x[8]);
    set(h, 8, read_word(h, K(84157cc), reg(h, 29, K(84157cc)) - 0x18, 8));
    set(h, 9, K(ab4d000));
    set(h, 9, read_word(h, K(84157d8), x[9], 8));
    compare(h, x[9], x[8], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        set(h, 30, K(84157f8));
        stop(h, 4, K(7fc826c), K(7fc826c), 0);
    }
    restore_caller(h, K(84157e4), sp + 0x50, 29);
    restore_caller(h, K(84157e4), sp + 0x58, 30);
    restore_caller(h, K(84157e8), sp + 0x40, 20);
    restore_caller(h, K(84157e8), sp + 0x48, 19);
    h->state.cpu.sp += 0x60;
    U next = cpu_action(h, 18, K(84157f0), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(84157f0));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
