#ifndef PMAP_BOOTSTRAP_STARTUP_TIMEOUT_NAMES_INC
#define PMAP_BOOTSTRAP_STARTUP_TIMEOUT_NAMES_INC

/* __chkstk_darwin: the authenticated indirect call is supplied by
 * startup_call_probe. This is its real 8724E98..8724ECC body, including
 * discarded byte reads. The probe leaves SP, X8 and its caller's LR intact. */
static void startup_timeout_probe(Context *h) {
    U *x = h->state.cpu.x;
    compare(h, reg(h, 9, K(8724ea0)), 0x1000, 64);
    set(h, 10, h->state.cpu.sp);
    if (h->state.cpu.nzcv & 2) {
        do {
            set(h, 10, x[10] - 0x1000);
            (void)read_word(h, K(8724eb0), x[10], 1);
            set(h, 9, x[9] - 0x1000);
            compare(h, x[9], 0x1000, 64);
        } while ((h->state.cpu.nzcv & 2) && !(h->state.cpu.nzcv & 4));
    }
    set(h, 10, x[10] - x[9]);
    (void)read_word(h, K(8724ec4), x[10], 1);
}

/* Actual short bzero arm: 7FC0C00..20 -> 7FC0D00..28, with the
 * shared backward edge to STR X1@7FC0CFC. No host bulk zero operation. */
static void startup_timeout_bzero(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(7fc0c00));
    set(h, 30, cpu_action(h, 17, K(7fc0c00), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(7fc0c04), sp, 29);
    save_caller(h, K(7fc0c04), sp + 8, 30);
    set(h, 29, sp);
    set(h, 2, reg(h, 1, K(7fc0c0c)));
    set(h, 1, 0);
    set(h, 3, reg(h, 0, K(7fc0c14)));
    compare(h, x[2], 0x80, 64);
    if (h->state.cpu.nzcv & 2)
        stop(h, 4, K(7fc0c20), K(7fc0c20), 0);
    for (;;) {
        U before = x[2];
        set(h, 2, before - 8);
        compare(h, before, 8, 64);
        if (!(h->state.cpu.nzcv & 2))
            break;
        write_word(h, K(7fc0cfc), x[3], 8, x[1]);
        set(h, 3, x[3] + 8);
    }
    set(h, 2, adds(h, x[2], 8));
    if (!(h->state.cpu.nzcv & 4)) {
        do {
            write_word(h, K(7fc0d10), x[3], 1, x[1]);
            set(h, 3, x[3] + 1);
            U before = x[2];
            set(h, 2, before - 1);
            compare(h, before, 1, 64);
        } while (!(h->state.cpu.nzcv & 4));
    }
    h->state.cpu.sp = reg(h, 29, K(7fc0d1c));
    restore_caller(h, K(7fc0d20), h->state.cpu.sp, 29);
    restore_caller(h, K(7fc0d20), h->state.cpu.sp + 8, 30);
    h->state.cpu.sp += 0x10;
    U next = cpu_action(h, 18, K(7fc0d24), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

/* machine_timeout_init -> machine_timeout_init_with_suffix, through the
 * first real SecureDTLookupEntry call. Public kern/machine.c:1305ff,1494.
 * Keep the dynamic buffers, caller frame, and DT out-parameter live. */
static void startup_timeout_names(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 1, K(70aff36));
    set(h, 30, cpu_action(h, 17, K(8033070), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    U saved_sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 28 - 2 * i;
        save_caller(h, K(8033074) + 4 * i, saved_sp + 16 * i, first);
        save_caller(h, K(8033074) + 4 * i, saved_sp + 16 * i + 8, first - 1);
    }
    save_caller(h, K(8033088), saved_sp + 0x50, 29);
    save_caller(h, K(8033088), saved_sp + 0x58, 30);
    set(h, 29, saved_sp + 0x50);
    h->state.cpu.sp -= 0x60;
    set(h, 24, reg(h, 1, K(8033094)));
    set(h, 19, reg(h, 0, K(8033098)));
    set(h, 8, K(ab4d000));
    set(h, 8, read_word(h, K(80330a4), x[8], 8));
    write_word(h, K(80330a8), x[29] - 0x58, 8, x[8]);
    set(h, 8, read_word(h, K(80330ac), x[0] + 0x38, 8));
    if (x[8]) {
        h->result->stop = K(80330b4);
        return; /* Real skip predicate setup/call remains the next boundary. */
    }
    set(h, 0, x[24]);
    set(h, 30, K(80330d8));
    startup_strlen(h);
    set(h, 8, h->state.cpu.sp);
    write_word(h, K(80330dc), reg(h, 29, K(80330dc)) - 0xa0, 8, x[8]);
    set(h, 22, x[0] + 0x1a);
    set(h, 9, x[22]);
    set(h, 17, K(79c4000));
    set(h, 16, read_word(h, K(80330f0), x[17], 8));
    startup_call_probe(h, K(80330f4));
    startup_timeout_probe(h);
    set(h, 8, h->state.cpu.sp);
    set(h, 9, x[0] + 0x29);
    set(h, 9, x[9] & ~UINT64_C(15));
    set(h, 20, x[8] - x[9]);
    h->state.cpu.sp = x[20];
    set(h, 0, x[20]);
    set(h, 1, x[22]);
    set(h, 30, K(8033118));
    startup_timeout_bzero(h);
    write_word(h, K(8033118), reg(h, 29, K(8033118)) - 0x98, 8, reg(h, 19, K(8033118)));
    set(h, 25, x[19] + 0x18);
    set(h, 0, x[20]);
    set(h, 1, x[25]);
    set(h, 2, x[22]);
    set(h, 30, K(8033130));
    startup_strlcpy(h);
    set(h, 0, reg(h, 20, K(8033130)));
    set(h, 1, reg(h, 24, K(8033134)));
    set(h, 2, reg(h, 22, K(8033138)));
    set(h, 30, K(8033140));
    startup_strlcat(h);
    set(h, 26, K(704f301));
    set(h, 0, x[26]);
    set(h, 30, K(8033150));
    startup_strlen(h);
    set(h, 23, reg(h, 22, K(8033150)) + x[0]);
    set(h, 8, x[23] + 0xf);
    set(h, 8, x[8] & ~UINT64_C(15));
    set(h, 9, x[23]);
    set(h, 17, K(79c4000));
    set(h, 16, read_word(h, K(8033168), x[17], 8));
    startup_call_probe(h, K(803316c));
    startup_timeout_probe(h);
    set(h, 9, h->state.cpu.sp);
    set(h, 21, x[9] - x[8]);
    h->state.cpu.sp = x[21];
    set(h, 0, x[21]);
    set(h, 1, x[23]);
    set(h, 30, K(8033188));
    startup_timeout_bzero(h);
    set(h, 0, reg(h, 21, K(8033188)));
    set(h, 1, reg(h, 25, K(803318c)));
    set(h, 2, reg(h, 23, K(8033190)));
    set(h, 30, K(8033198));
    startup_strlcpy(h);
    set(h, 0, reg(h, 21, K(8033198)));
    set(h, 1, reg(h, 24, K(803319c)));
    set(h, 2, reg(h, 23, K(80331a0)));
    set(h, 30, K(80331a8));
    startup_strlcat(h);
    set(h, 0, reg(h, 21, K(80331a8)));
    set(h, 1, reg(h, 26, K(80331ac)));
    set(h, 2, reg(h, 23, K(80331b0)));
    set(h, 30, K(80331b8));
    startup_strlcat(h);
    set(h, 28, K(704f308));
    set(h, 0, x[28]);
    set(h, 30, K(80331c8));
    startup_strlen(h);
    set(h, 27, reg(h, 22, K(80331c8)) + x[0]);
    set(h, 8, x[27] + 0xf);
    set(h, 8, x[8] & ~UINT64_C(15));
    set(h, 9, x[27]);
    set(h, 17, K(79c4000));
    set(h, 16, read_word(h, K(80331e0), x[17], 8));
    startup_call_probe(h, K(80331e4));
    startup_timeout_probe(h);
    set(h, 9, h->state.cpu.sp);
    set(h, 23, x[9] - x[8]);
    h->state.cpu.sp = x[23];
    set(h, 0, x[23]);
    set(h, 1, x[27]);
    set(h, 30, K(8033200));
    startup_timeout_bzero(h);
    set(h, 0, reg(h, 23, K(8033200)));
    set(h, 1, reg(h, 28, K(8033204)));
    set(h, 2, reg(h, 27, K(8033208)));
    set(h, 30, K(8033210));
    startup_strlcpy(h);
    set(h, 0, reg(h, 23, K(8033210)));
    set(h, 1, reg(h, 25, K(8033214)));
    set(h, 2, reg(h, 27, K(8033218)));
    set(h, 30, K(8033220));
    startup_strlcat(h);
    set(h, 0, reg(h, 23, K(8033220)));
    set(h, 1, reg(h, 24, K(8033224)));
    set(h, 2, reg(h, 27, K(8033228)));
    set(h, 30, K(8033230));
    startup_strlcat(h);
    set(h, 0, reg(h, 28, K(8033230)));
    set(h, 30, K(8033238));
    startup_strlen(h);
    set(h, 19, x[0]);
    set(h, 0, reg(h, 26, K(803323c)));
    set(h, 30, K(8033244));
    startup_strlen(h);
    set(h, 8, reg(h, 22, K(8033244)) + reg(h, 19, K(8033244)));
    set(h, 26, x[8] + x[0]);
    set(h, 8, x[26] + 0xf);
    set(h, 8, x[8] & ~UINT64_C(15));
    set(h, 9, x[26]);
    set(h, 17, K(79c4000));
    set(h, 16, read_word(h, K(8033260), x[17], 8));
    startup_call_probe(h, K(8033264));
    startup_timeout_probe(h);
    set(h, 9, h->state.cpu.sp);
    set(h, 22, x[9] - x[8]);
    h->state.cpu.sp = x[22];
    set(h, 0, x[22]);
    set(h, 1, x[26]);
    set(h, 30, K(8033280));
    startup_timeout_bzero(h);
    set(h, 0, reg(h, 22, K(8033280)));
    set(h, 1, reg(h, 28, K(8033284)));
    set(h, 2, reg(h, 26, K(8033288)));
    set(h, 30, K(8033290));
    startup_strlcpy(h);
    set(h, 0, reg(h, 22, K(8033290)));
    set(h, 1, reg(h, 25, K(8033294)));
    set(h, 2, reg(h, 26, K(8033298)));
    set(h, 30, K(80332a0));
    startup_strlcat(h);
    compare(h, reg(h, 26, K(80332a0)), reg(h, 27, K(80332a0)), 64);
    if (!(h->state.cpu.nzcv & 2)) {
        h->result->stop = K(8033828);
        return;
    }
    set(h, 0, reg(h, 22, K(80332a8)));
    set(h, 1, reg(h, 24, K(80332ac)));
    set(h, 2, reg(h, 27, K(80332b0)));
    set(h, 30, K(80332b8));
    startup_strlcat(h);
    set(h, 1, K(704f301));
    set(h, 0, reg(h, 22, K(80332c0)));
    set(h, 2, reg(h, 26, K(80332c4)));
    set(h, 30, K(80332cc));
    startup_strlcat(h);
    write_word(h, K(80332cc), reg(h, 29, K(80332cc)) - 0x68, 8, 0);
    write_word(h, K(80332cc), x[29] - 0x60, 8, 0);
    set(h, 1, K(704f314));
    set(h, 2, x[29] - 0x60);
    set(h, 0, 0);
    set(h, 30, K(80332e4));
    h->result->stop = K(8700a50);
}

#endif
