#ifndef PMAP_BOOTSTRAP_STARTUP_LOCK_TIMEOUT_INC
#define PMAP_BOOTSTRAP_STARTUP_LOCK_TIMEOUT_INC

/* ml_init_lock_timeout, 21G93 8736B94..8736D80.  All four queries use the
 * actual shared PE parser and the live BootArgs.  Timeout and clock inputs
 * belong to their earlier startup producers, not to cold declarations here. */
static void startup_lock_timeout(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8736b94));
    set(h, 30, cpu_action(h, 17, K(8736b94), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 24 - i * 2;
        save_caller(h, K(8736b9c) + i * 4, sp + 0x20 + i * 0x10, first);
        save_caller(h, K(8736b9c) + i * 4, sp + 0x28 + i * 0x10, first - 1);
    }
    save_caller(h, K(8736ba8), sp + 0x50, 29);
    save_caller(h, K(8736ba8), sp + 0x58, 30);
    set(h, 29, sp + 0x50);
    set(h, 22, UINT64_C(0xffffffffffff3600));
    set(h, 22, (x[22] & ~UINT64_C(0xffff0000)) | UINT64_C(0xc4650000));
    set(h, 20, 0xca00);
    set(h, 20, (uint32_t)x[20] | UINT32_C(0x3b9a0000));
    set(h, 23, 0x4240);
    set(h, 23, (uint32_t)x[23] | UINT32_C(0x000f0000));
    write_word(h, K(8736bc8), sp + 0x1c, 4, 0);
    set(h, 19, K(7ad5000));
    set(h, 8, read_word(h, K(8736bd0), x[19] + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705c000));
    set(h, 1, x[1] + 0xd29);
    set(h, 2, sp + 0x1c);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(8736bf0));
    tunable_parser(h);
    set(h, 21, K(ab28000));
    set(h, 21, x[21] + 0);
    if ((uint32_t)reg(h, 0, K(8736bf8))) {
        set(h, 8, read_word(h, K(8736bfc), sp + 0x1c, 4));
        set(h, 9, 1000);
        set(h, 9, x[8] * x[9]);
        set(h, 10, reg(h, 23, K(8736c08)) ? x[8] / x[23] : 0);
        set(h, 11, read_word(h, K(8736c0c), reg(h, 21, K(8736c0c)), 4));
        set(h, 9, x[10] * reg(h, 22, K(8736c10)) + x[9]);
        set(h, 9, x[9] * x[11]);
        set(h, 9, reg(h, 20, K(8736c18)) ? x[9] / x[20] : 0);
        set(h, 24, x[10] * x[11] + x[9]);
        set(h, 9, K(7a64000));
        write_word(h, K(8736c24), x[9] + 0xcd8, 8, x[24]);
    } else {
        set(h, 8, K(7a64000));
        set(h, 24, read_word(h, K(8736c30), x[8] + 0xcd8, 8));
        set(h, 8, read_word(h, K(8736c34), reg(h, 21, K(8736c34)), 4));
        set(h, 9, x[8] ? x[24] / x[8] : 0);
        set(h, 10, x[24] - x[9] * x[8]);
        set(h, 10, x[10] * reg(h, 20, K(8736c40)));
        set(h, 8, x[8] ? x[10] / x[8] : 0);
        set(h, 8, x[9] * x[20] + x[8]);
        set(h, 8, x[8] >> 3);
        set(h, 9, 0xf7cf);
        set(h, 9, (x[9] & ~UINT64_C(0xffff0000)) | UINT64_C(0xe3530000));
        set(h, 9, (x[9] & ~UINT64_C(0xffff00000000)) | UINT64_C(0x9ba500000000));
        set(h, 9, (x[9] & ~UINT64_C(0xffff000000000000)) | UINT64_C(0x20c4000000000000));
        set(h, 8, startup_umulh(x[8], x[9]));
        set(h, 8, x[8] >> 4);
    }
    set(h, 9, K(ab81000));
    write_word(h, K(8736c6c), x[9] + 0xca8, 8, x[8]);
    set(h, 8, read_word(h, K(8736c70), reg(h, 19, K(8736c70)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705c000));
    set(h, 1, x[1] + 0xd31);
    set(h, 2, sp + 0x1c);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(8736c90));
    tunable_parser(h);
    if ((uint32_t)reg(h, 0, K(8736c90))) {
        set(h, 8, read_word(h, K(8736c94), sp + 0x1c, 4));
        set(h, 9, 1000);
        set(h, 9, x[8] * x[9]);
        set(h, 8, reg(h, 23, K(8736ca0)) ? x[8] / x[23] : 0);
        set(h, 10, read_word(h, K(8736ca4), reg(h, 21, K(8736ca4)), 4));
        set(h, 9, x[8] * reg(h, 22, K(8736ca8)) + x[9]);
        set(h, 9, x[9] * x[10]);
        set(h, 9, reg(h, 20, K(8736cb0)) ? x[9] / x[20] : 0);
        set(h, 8, x[8] * x[10] + x[9]);
        set(h, 9, K(7a64000));
        write_word(h, K(8736cc8), x[9] + 0xce0, 8, x[8]);
    } else if (reg(h, 24, K(8736cbc))) {
        set(h, 8, x[24] >> 1);
        set(h, 9, K(7a64000));
        write_word(h, K(8736cc8), x[9] + 0xce0, 8, x[8]);
    }
    write_word(h, K(8736ccc), sp + 0x10, 8, 0);
    set(h, 8, read_word(h, K(8736cd0), reg(h, 19, K(8736cd0)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705c000));
    set(h, 1, x[1] + 0xd39);
    set(h, 2, sp + 0x10);
    set(h, 3, 8);
    set(h, 4, 0);
    set(h, 30, K(8736cf0));
    tunable_parser(h);
    set(h, 8, K(7a64000));
    if ((uint32_t)reg(h, 0, K(8736cf4))) {
        set(h, 9, read_word(h, K(8736cf8), sp + 0x10, 8));
        set(h, 10, 0xf424);
        compare(h, x[9], x[10], 64);
        set(h, 9, (h->state.cpu.nzcv & 2) ? x[10] : x[9]);
        write_word(h, K(8736d08), sp + 0x10, 8, x[9]);
        set(h, 10, read_word(h, K(8736d0c), reg(h, 21, K(8736d0c)), 4));
        set(h, 9, x[9] * x[10]);
        set(h, 10, 1000);
        set(h, 9, x[9] * x[10]);
        set(h, 9, reg(h, 20, K(8736d1c)) ? x[9] / x[20] : 0);
        write_word(h, K(8736d20), x[8] + 0xce8, 8, x[9]);
    } else {
        (void)read_word(h, K(8736d28), x[8] + 0xce8, 8); /* LDR XZR still reads. */
    }
    set(h, 8, read_word(h, K(8736d2c), x[8] + 0xce8, 8));
    set(h, 9, K(ab81000));
    write_word(h, K(8736d34), x[9] + 0xcb0, 8, x[8]);
    set(h, 9, K(ab81000));
    write_word(h, K(8736d3c), x[9] + 0xcb8, 8, x[8]);
    set(h, 8, 500);
    write_word(h, K(8736d44), sp + 8, 8, x[8]);
    set(h, 8, read_word(h, K(8736d48), reg(h, 19, K(8736d48)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705c000));
    set(h, 1, x[1] + 0xd41);
    set(h, 2, sp + 8);
    set(h, 3, 8);
    set(h, 4, 0);
    set(h, 30, K(8736d68));
    tunable_parser(h);
    restore_caller(h, K(8736d68), sp + 0x50, 29);
    restore_caller(h, K(8736d68), sp + 0x58, 30);
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 20 + i * 2;
        U offset = 0x40 - i * 0x10;
        restore_caller(h, K(8736d6c) + i * 4, sp + offset, first);
        restore_caller(h, K(8736d6c) + i * 4, sp + offset + 8, first - 1);
    }
    h->state.cpu.sp += 0x60;
    U next = cpu_action(h, 18, K(8736d7c), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8736d7c));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
