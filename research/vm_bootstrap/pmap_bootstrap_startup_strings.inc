/* Ordinary 21G93 strlen, strlcpy and strlcat on the caller's live Frame.
 * strlen keeps the aligned SIMD reads, lane table and prefix-mask reads;
 * strlcat's target body uses byte loops rather than a strnlen call. */
static void startup_strlen(Context *h) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    U lr = reg(h, 30, K(7fc68c0));
    trace_leaf_enter(h, K(7fc68c0), lr);
    set(h, 1, reg(h, 0, K(7fc68cc)) & ~UINT64_C(15));
    load_vector(h, K(7fc68d0), x[1], 0);
    set(h, 3, K(7fc6800));
    load_vector(h, K(7fc68d8), x[3], 2);
    set(h, 3, x[3] + 16);
    set(h, 2, x[0] & 15);
    set(h, 3, x[3] - x[2]);
    load_vector(h, K(7fc68e4), x[3], 1);
    q[0] |= q[2];
    q[1] |= q[3];
    for (;;) {
        unsigned char lanes[16];
        memcpy(lanes, q, sizeof(lanes));
        unsigned minimum = 255;
        for (unsigned i = 0; i < 16; ++i)
            if (lanes[i] < minimum)
                minimum = lanes[i];
        /* UMINV B1 clears the other bits of V1; FMOV writes W2. */
        q[2] = minimum;
        q[3] = 0;
        set(h, 2, minimum);
        if (!x[2])
            break;
        U address = x[1] + 16;
        load_vector(h, K(7fc68f0), address, 0);
        set(h, 1, address);
    }
    unsigned char lanes[16], indices[16];
    memcpy(lanes, q, sizeof(lanes));
    memcpy(indices, q + 4, sizeof(indices));
    q[2] = q[3] = 0; /* EOR V1.16B,V1.16B,V1.16B */
    unsigned minimum = 255;
    for (unsigned i = 0; i < 16; ++i) {
        lanes[i] = (unsigned char)((lanes[i] ? 255 : 0) | indices[i]);
        if (lanes[i] < minimum)
            minimum = lanes[i];
    }
    memcpy(q, lanes, sizeof(lanes));
    q[2] = minimum;
    q[3] = 0;
    set(h, 2, minimum);
    set(h, 0, x[1] - x[0]);
    set(h, 0, x[0] + x[2]);
    trace_return(h, K(7fc691c), K(7fc6920), lr);
}

static void startup_strlcpy(Context *h) {
    U *x = h->state.cpu.x;
    U lr = reg(h, 30, K(8125fcc));
    set(h, 30, cpu_action(h, 17, K(8125fcc), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8125fd0), sp, 22);
    save_caller(h, K(8125fd0), sp + 8, 21);
    save_caller(h, K(8125fd4), sp + 0x10, 20);
    save_caller(h, K(8125fd4), sp + 0x18, 19);
    save_caller(h, K(8125fd8), sp + 0x20, 29);
    save_caller(h, K(8125fd8), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    set(h, 22, reg(h, 2, K(8125fe0)));
    set(h, 21, reg(h, 1, K(8125fe4)));
    set(h, 20, reg(h, 0, K(8125fe8)));
    set(h, 0, x[1]);
    set(h, 30, K(8125ff4));
    startup_strlen(h);
    set(h, 19, x[0]);
    set(h, 2, x[0] + 1);
    compare(h, x[2], x[22], 64);
    if (x[2] < x[22]) {
        set(h, 0, x[20]);
        set(h, 1, x[21]);
        set(h, 30, K(8126010));
        copy_short(h, K(8126010));
    } else if (x[22]) {
        set(h, 22, x[22] - 1);
        set(h, 0, x[20]);
        set(h, 1, x[21]);
        set(h, 2, x[22]);
        set(h, 30, K(812602c));
        copy_short(h, K(812602c));
        write_word(h, K(812602c), x[20] + x[22], 1, 0);
    }
    set(h, 0, x[19]);
    restore_caller(h, K(8126034), sp + 0x20, 29);
    restore_caller(h, K(8126034), sp + 0x28, 30);
    restore_caller(h, K(8126038), sp + 0x10, 20);
    restore_caller(h, K(8126038), sp + 0x18, 19);
    restore_caller(h, K(812603c), sp, 22);
    restore_caller(h, K(812603c), sp + 8, 21);
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(8126040), UINT64_C(0xd65f0fff));
    if (next != lr)
        stop(h, 4, next, next, 0);
}

static void startup_strlcat(Context *h) {
    U *x = h->state.cpu.x;
    U lr = reg(h, 30, K(8125f28));
    set(h, 30, cpu_action(h, 17, K(8125f28), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8125f2c), sp, 20);
    save_caller(h, K(8125f2c), sp + 8, 19);
    save_caller(h, K(8125f30), sp + 0x10, 29);
    save_caller(h, K(8125f30), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 8, reg(h, 0, K(8125f38)));
    if (reg(h, 2, K(8125f3c))) {
        set(h, 9, x[0] + x[2]);
        set(h, 10, x[2]);
        set(h, 8, x[0]);
        for (;;) {
            set(h, 11, read_word(h, K(8125f4c), x[8], 1));
            if (!x[11])
                break;
            set(h, 8, x[8] + 1);
            U remaining = x[10];
            set(h, 10, remaining - 1);
            compare(h, remaining, 1, 64);
            if (!x[10]) {
                set(h, 8, x[9]);
                break;
            }
        }
    }
    set(h, 19, x[8] - x[0]);
    U capacity = x[2];
    set(h, 9, capacity - x[19]);
    compare(h, capacity, x[19], 64);
    if (!x[9]) {
        set(h, 0, reg(h, 1, K(8125fa4)));
        set(h, 30, K(8125fac));
        startup_strlen(h);
    } else {
        set(h, 11, read_word(h, K(8125f70), reg(h, 1, K(8125f70)), 1));
        set(h, 10, x[1]); /* either 8125F78 or 8125FB0 */
        if (x[11]) {
            for (;;) {
                U remaining = x[9];
                set(h, 9, remaining - 1);
                compare(h, remaining, 1, 64);
                if (x[9]) {
                    write_word(h, K(8125f80), x[8], 1, x[11]);
                    set(h, 8, x[8] + 1);
                    U address = x[10] + 1;
                    set(h, 11, read_word(h, K(8125f84), address, 1));
                    set(h, 10, address);
                } else {
                    set(h, 9, 1);
                    U address = x[10] + 1;
                    set(h, 11, read_word(h, K(8125f98), address, 1));
                    set(h, 10, address);
                }
                if (!x[11])
                    break;
            }
        }
        write_word(h, K(8125fb4), x[8], 1, 0);
        set(h, 0, x[10] - x[1]);
    }
    set(h, 0, x[0] + x[19]);
    restore_caller(h, K(8125fc0), sp + 0x10, 29);
    restore_caller(h, K(8125fc0), sp + 0x18, 30);
    restore_caller(h, K(8125fc4), sp, 20);
    restore_caller(h, K(8125fc4), sp + 8, 19);
    h->state.cpu.sp += 0x20;
    U next = cpu_action(h, 18, K(8125fc8), UINT64_C(0xd65f0fff));
    if (next != lr)
        stop(h, 4, next, next, 0);
}
