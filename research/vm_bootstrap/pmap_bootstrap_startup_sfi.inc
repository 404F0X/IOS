#ifndef PMAP_BOOTSTRAP_STARTUP_SFI_INC
#define PMAP_BOOTSTRAP_STARTUP_SFI_INC

/* 21G93 sfi_class_register, 873090C..87309B8.  Registration pointers
 * already belong to the caller's software IA domain; copying a continuation
 * does not authenticate it or call it. */
static void startup_sfi(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(873090c));
    set(h, 30, cpu_action(h, 17, K(873090c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8730914), sp + 0x20, 29);
    save_caller(h, K(8730914), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    set(h, 8, read_word(h, K(873091c), reg(h, 0, K(873091c)), 4));
    compare(h, x[8], 0x11, 32);
    if (x[8] >= 0x11) {
        set(h, 9, 0xd6);
        set(h, 10, K(7050000));
        set(h, 10, x[10] + 0x10d);
        write_word(h, K(8730984), sp + 8, 8, x[10]);
        write_word(h, K(8730984), sp + 0x10, 8, x[9]);
        write_word(h, K(8730988), sp, 8, x[8]);
        set(h, 0, K(7050000));
        set(h, 0, x[0] + 0xef);
        set(h, 30, K(8730998));
        stop(h, 4, K(872d078), K(872d078), 0);
    }
    set(h, 9, 0x60);
    set(h, 10, K(ab56000));
    set(h, 10, x[10] + 0x280);
    set(h, 9, x[8] * x[9] + x[10]);
    U continuation = x[9] + 0x48;
    set(h, 11, read_word(h, K(8730938), continuation, 8));
    set(h, 9, continuation); /* LDR X11,[X9,#0x48]! */
    if (x[11]) {
        set(h, 9, 0xd9);
        set(h, 10, K(7050000));
        set(h, 10, x[10] + 0x10d);
        write_word(h, K(87309a4), sp + 8, 8, x[10]);
        write_word(h, K(87309a4), sp + 0x10, 8, x[9]);
        write_word(h, K(87309a8), sp, 8, x[8]);
        set(h, 0, K(7050000));
        set(h, 0, x[0] + 0x113);
        set(h, 30, K(87309b8));
        stop(h, 4, K(872d078), K(872d078), 0);
    }
    set(h, 11, 0x60);
    set(h, 8, x[8] * x[11] + x[10]);
    write_word(h, K(8730948), x[8] + 0x24, 4, 0);
    set(h, 10, 1);
    write_word(h, K(8730950), x[8] + 0x28, 4, x[10]);
    set(h, 10, read_word(h, K(8730954), reg(h, 0, K(8730954)) + 8, 8));
    write_word(h, K(8730958), x[9], 8, x[10]);
    set(h, 9, read_word(h, K(873095c), x[0] + 0x10, 8));
    write_word(h, K(8730960), x[8] + 0x50, 8, x[9]);
    set(h, 9, read_word(h, K(8730964), x[0] + 0x18, 8));
    write_word(h, K(8730968), x[8] + 0x58, 8, x[9]);
    restore_caller(h, K(873096c), sp + 0x20, 29);
    restore_caller(h, K(873096c), sp + 0x28, 30);
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(8730974), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8730974));
    h->result->stop = next;
    h->result->returned = 1;
}

/* __smr_domain_init, 87309B8..8730A90.  The TUNABLES registrations use
 * startup_phase == 0 and the actual current thread/CPU chain.  A later phase
 * stops at its real allocation call, with the original arguments and LR. */
static void startup_late_register(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(87309b8));
    set(h, 30, cpu_action(h, 17, K(87309b8), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(87309bc), sp, 20);
    save_caller(h, K(87309bc), sp + 8, 19);
    save_caller(h, K(87309c0), sp + 0x10, 29);
    save_caller(h, K(87309c0), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 19, reg(h, 0, K(87309c8)));
    set(h, 8, K(7a92000));
    set(h, 8, read_word(h, K(87309d0), x[8] + 0xe04, 4));
    if (x[8]) {
        set(h, 8, K(79d3000));
        set(h, 20, read_word(h, K(87309dc), x[8] + 0xb78, 4));
        set(h, 1, x[20] << 7);
        compare(h, x[20], 0x80, 32);
        if (x[20] > 0x80) {
            set(h, 8, K(7ad2000));
            set(h, 0, read_word(h, K(8730a24), x[8] + 0x798, 8));
            set(h, 2, 0x7f);
            set(h, 3, 0x141);
            set(h, 3, (x[3] & UINT64_C(0xffff)) | UINT64_C(0x100000));
            set(h, 4, 0xd);
            set(h, 5, 0);
            set(h, 30, K(8730a40));
            stop(h, 4, K(80c8148), K(80c8148), 0);
        }
        set(h, 0, K(ab61000));
        set(h, 0, x[0] + 0);
        set(h, 2, 0x7f);
        set(h, 30, K(87309fc));
        stop(h, 4, K(8085140), K(8085140), 0);
    }
    set(h, 8, cpu_action(h, 8, K(8730a04), UINT64_C(0xd538d088)));
    set(h, 8, read_word(h, K(8730a08), x[8] + 0x1a0, 8));
    U number = read_word(h, K(8730a0c), x[8], 2);
    set(h, 8, (number & 0x8000) ? number | UINT64_C(0xffffffffffff0000) : number);
    set(h, 8, x[19] - (x[8] << 7));
    set(h, 8, x[8] + 0x20);
    write_word(h, K(8730a18), x[19] + 0x10, 8, x[8]);
    restore_caller(h, K(8730a84), sp + 0x10, 29);
    restore_caller(h, K(8730a84), sp + 0x18, 30);
    restore_caller(h, K(8730a88), sp, 20);
    restore_caller(h, K(8730a88), sp + 8, 19);
    h->state.cpu.sp += 0x20;
    U next = cpu_action(h, 18, K(8730a8c), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8730a8c));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
