/* snprintf and uuid_unparse_upper around the real _doprnt call. The
 * formatter sees the caller's actual variadic words, signed output callback
 * and the buffer/capacity pair owned by this activation of snprintf. */
static void startup_snprintf(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8497994), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(849799c), sp + 0x20, 29);
    save_caller(h, K(849799c), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    set(h, 8, sp + 0x30);
    write_word(h, K(84979a8), sp + 8, 8, x[8]);
    write_word(h, K(84979a8), sp + 0x10, 8, reg(h, 0, K(84979a8)));
    write_word(h, K(84979ac), sp + 0x18, 8, reg(h, 1, K(84979ac)));
    set(h, 16, K(84979f8));
    set(h, 17, 0xae56);
    sign_callback(h, K(84979bc));
    set(h, 1, sp + 0x30);
    set(h, 3, sp + 0x10);
    set(h, 0, reg(h, 2, K(84979c8)));
    set(h, 2, x[16]);
    set(h, 4, 10);
    set(h, 5, 0);
    set(h, 30, K(84979dc));
    h->result->stop = K(8036178);
}

static void finish_uuid_format(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(84979dc), sp + 0x18, 8));
    if (x[8]) {
        set(h, 8, read_word(h, K(84979e4), sp + 0x10, 8));
        write_word(h, K(84979e8), x[8], 1, 0);
    }
    restore_caller(h, K(84979ec), sp + 0x20, 29);
    restore_caller(h, K(84979ec), sp + 0x28, 30);
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(84979f4), UINT64_C(0xd65f0fff));
    if (next != K(85cb654))
        stop(h, 4, next, next, 0);
    sp = h->state.cpu.sp;
    restore_caller(h, K(85cb654), sp + 0x80, 29);
    restore_caller(h, K(85cb654), sp + 0x88, 30);
    h->state.cpu.sp += 0x90;
    h->result->stop = cpu_action(h, 18, K(85cb65c), UINT64_C(0xd65f0fff));
}

/* The debug tunable was already scanned by record 50. Its untouched static
 * value selects the normal startup path on the composed CPU6 tree. */
static void finish_panic_init(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(872cf20), K(7ad5578), 4));
    if (x[8]) {
        h->result->stop = K(872cf28);
        return;
    }
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    for (unsigned i = 0; i < 4; i++)
        write_word(h, K(872cf4c), sp + 0x30 + 8 * i, 8, 0);
    for (unsigned i = 0; i < 4; i++)
        write_word(h, K(872cf50), sp + 0x10 + 8 * i, 8, 0);
    write_word(h, K(872cf54), sp, 8, 0);
    write_word(h, K(872cf54), sp + 8, 8, 0);
    set(h, 8, read_word(h, K(872cf5c), K(7ad5568), 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(7047265));
    set(h, 2, sp);
    set(h, 3, 0x50);
    set(h, 4, 0);
    set(h, 30, K(872cf7c));
    tunable_parser(h);
    set(h, 8, K(79c8000));
    write_word(h, K(872cf80), x[8] + 0x4b8, 4, x[0]);
    set(h, 8, read_word(h, K(872cf84), reg(h, 29, K(872cf84)) - 8, 8));
    set(h, 9, read_word(h, K(872cf90), K(ab4d000), 8));
    compare(h, x[9], x[8], 64);
    if (x[9] != x[8]) {
        h->result->stop = K(872cfa8);
        return;
    }
    restore_caller(h, K(872cf9c), sp + 0x60, 29);
    restore_caller(h, K(872cf9c), sp + 0x68, 30);
    h->state.cpu.sp += 0x70;
    h->result->stop = cpu_action(h, 18, K(872cfa4), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}
