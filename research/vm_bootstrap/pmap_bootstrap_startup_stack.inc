#ifndef PMAP_BOOTSTRAP_STARTUP_STACK_INC
#define PMAP_BOOTSTRAP_STARTUP_STACK_INC

/* stack_init, 21G93 8052C14..8052D28; public kern/stack.c:96..131.
 * The live BootArgs and shared parser decide whether kernel_stack_pages is
 * present. Typed caller spills retain their original symbolic provenance. */
static void startup_stack(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8052c14));
    set(h, 30, cpu_action(h, 17, K(8052c14), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x50;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8052c1c), sp + 0x30, 20);
    save_caller(h, K(8052c1c), sp + 0x38, 19);
    save_caller(h, K(8052c20), sp + 0x40, 29);
    save_caller(h, K(8052c20), sp + 0x48, 30);
    set(h, 29, sp + 0x40);
    set(h, 8, 1);
    write_word(h, K(8052c2c), x[29] - 0x14, 4, x[8]);
    set(h, 8, 0x4000);
    set(h, 20, K(7a8c000));
    write_word(h, K(8052c38), x[20] + 0xb00, 8, x[8]);
    set(h, 8, UINT64_C(0xffffffffffffc000));
    set(h, 19, K(79d2000));
    write_word(h, K(8052c44), x[19] + 0xf88, 8, x[8]);
    set(h, 8, K(7ad5000));
    set(h, 8, read_word(h, K(8052c4c), x[8] + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(7050000));
    set(h, 1, x[1] + 0x2e9);
    set(h, 2, x[29] - 0x14);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(8052c6c));
    tunable_parser(h);
    if ((uint32_t)reg(h, 0, K(8052c6c))) {
        set(h, 8, read_word(h, K(8052c70), reg(h, 29, K(8052c70)) - 0x14, 4));
        set(h, 8, (uint32_t)(x[8] << 14));
        write_word(h, K(8052c78), reg(h, 20, K(8052c78)) + 0xb00, 8, x[8]);
    } else {
        set(h, 8, read_word(h, K(8052c80), reg(h, 20, K(8052c80)) + 0xb00, 8));
    }
    set(h, 9, 0x3fff);
    set(h, 9, adds(h, x[8], x[9]));
    if (h->state.cpu.nzcv & 2) {
        /* Actual overflow panic argument setup, then the external call. */
        set(h, 8, K(70ab000));
        set(h, 8, x[8] + 0x6b3);
        set(h, 9, 0x1c1);
        write_word(h, K(8052cf0), sp, 8, x[8]);
        write_word(h, K(8052cf0), sp + 8, 8, x[9]);
        set(h, 0, K(70ab000));
        set(h, 0, x[0] + 0x69a);
        set(h, 30, K(8052d00));
        stop(h, 4, K(872d078), K(872d078), 0);
    }
    set(h, 9, x[9] & UINT64_C(0xffffffffffffc000));
    compare(h, x[8], x[9], 64);
    if (x[8] < x[9]) {
        /* Actual alignment panic argument setup, then the external call. */
        set(h, 8, read_word(h, K(8052d00), reg(h, 20, K(8052d00)) + 0xb00, 8));
        set(h, 9, 0x7d);
        set(h, 10, K(7050000));
        set(h, 10, x[10] + 0x33c);
        write_word(h, K(8052d10), sp + 0x10, 8, x[10]);
        write_word(h, K(8052d10), sp + 0x18, 8, x[9]);
        set(h, 9, 0x4000);
        write_word(h, K(8052d18), sp, 8, x[8]);
        write_word(h, K(8052d18), sp + 8, 8, x[9]);
        set(h, 0, K(7050000));
        set(h, 0, x[0] + 0x2fc);
        set(h, 30, K(8052d28));
        stop(h, 4, K(872d078), K(872d078), 0);
    }
    set(h, 9, x[8] - 1);
    U leading_zeroes = 0;
    for (U bit = UINT64_C(1) << 63; bit && !(x[8] & bit); bit >>= 1)
        ++leading_zeroes;
    set(h, 10, leading_zeroes);
    set(h, 10, 0 - x[10]);
    set(h, 11, 1);
    set(h, 10, x[11] << (x[10] & 63));
    compare(h, x[8], 0, 64);
    if (!x[8])
        set(h, 10, 1); /* CSINC X10,X10,XZR,NE */
    U bits = x[8] & x[9];
    h->state.cpu.nzcv = (bits >> 63 ? 8 : 0) | (!bits ? 4 : 0);
    h->state.cpu.nzcv_known = 1;
    if (!(h->state.cpu.nzcv & 4))
        set(h, 8, x[10]);
    set(h, 9, x[8] - 1);
    set(h, 10, K(79d2000));
    write_word(h, K(8052cc8), x[10] + 0xf80, 8, x[9]);
    set(h, 8, 0 - x[8]);
    write_word(h, K(8052cd0), reg(h, 19, K(8052cd0)) + 0xf88, 8, x[8]);
    restore_caller(h, K(8052cd4), sp + 0x40, 29);
    restore_caller(h, K(8052cd4), sp + 0x48, 30);
    restore_caller(h, K(8052cd8), sp + 0x30, 20);
    restore_caller(h, K(8052cd8), sp + 0x38, 19);
    h->state.cpu.sp += 0x50;
    U next = cpu_action(h, 18, K(8052ce0), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8052ce0));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
