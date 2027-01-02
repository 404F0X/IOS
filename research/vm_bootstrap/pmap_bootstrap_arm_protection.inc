#ifndef PMAP_BOOTSTRAP_ARM_PROTECTION_INC
#define PMAP_BOOTSTRAP_ARM_PROTECTION_INC

/* 21G93 arm_vm_prot_init; public arm_init_sptm.c:1212..1345.
 * Consume the real KC publications, PE payload and SecureDT results. The
 * CPU6 combined tree supplies a TrustCache pair and a zero AuxKC header.
 * Physical conversion uses the same published phystokv rows as arm_vm_init. */
static void arm_protection_finish(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(815192c), reg(h, 20, K(815192c)) + 0x38, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(8151934), x[9] + 0x68, 8, x[8]);
    set(h, 8, K(79d9000));
    set(h, 8, read_word(h, K(815193c), x[8] + 0x70, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(8151944), x[9] + 0x78, 8, x[8]);
    restore_caller(h, K(8151948), sp + 0xa0, 29);
    restore_caller(h, K(8151948), sp + 0xa8, 30);
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 20 + 2 * i;
        U address = sp + 0x90 - 0x10 * i;
        U pc = K(815194c) + 4 * i;
        restore_caller(h, pc, address, first);
        restore_caller(h, pc, address + 8, first - 1);
    }
    h->state.cpu.sp += 0xb0;
    h->result->stop = cpu_action(h, 18, K(8151964), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}

/* Resume the real SecureDTGetProperty("AuxKC") at 8151884. */
static void arm_protection_aux(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U value = reg(h, 0, K(8151884));
    compare(h, value, 1, 32);
    if ((uint32_t)value == 1) {
        set(h, 4, read_word(h, K(815188c), reg(h, 24, K(815188c)) + 0x3d8, 8));
        set(h, 8, read_word(h, K(8151890), reg(h, 25, K(8151890)) + 0x3e8, 8));
        set(h, 5, x[8] - x[4]);
        set(h, 1, K(705b80c));
        set(h, 2, sp + 0x30);
        set(h, 3, sp + 0x28);
        set(h, 0, reg(h, 19, K(81518a8)));
        set(h, 30, K(81518b0));
        h->result->stop = K(8700d6c);
        return;
    }
    arm_protection_finish(h);
}

static void arm_protection_aux_header(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U value = reg(h, 0, K(81518b0));
    compare(h, value, 1, 32);
    if ((uint32_t)value == 1) {
        set(h, 8, read_word(h, K(81518b8), sp + 0x30, 8));
        set(h, 0, read_word(h, K(81518bc), x[8], 8));
        if (x[0]) {
            set(h, 19, read_word(h, K(81518c4), sp + 0x38, 8));
            set(h, 8, read_word(h, K(81518c8), x[19], 8));
            if (x[8])
                stop(h, 4, K(81518d0), K(81518d0), 0);
        }
    }
    arm_protection_finish(h);
}

static void arm_protection_extra(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(8151830), reg(h, 27, K(8151830)) + 0x20, 8));
    if (x[8]) {
        set(h, 8, read_word(h, K(8151838), reg(h, 26, K(8151838)) + 0x18, 8));
        set(h, 9, read_word(h, K(815183c), reg(h, 20, K(815183c)) + 0x38, 8));
        compare(h, x[8], x[9], 64);
        if (x[8] > x[9])
            stop(h, 4, K(8151968), K(8151968), 0);
        write_word(h, K(8151848), x[20] + 0x38, 8, x[8]);
        set(h, 9, read_word(h, K(815184c), reg(h, 21, K(815184c)) + 0x40, 8));
        compare(h, x[8], x[9], 64);
        if (x[8] <= x[9])
            write_word(h, K(8151858), x[21] + 0x40, 8, x[8]);
    }
    write_word(h, K(815185c), sp + 0x30, 8, 0);
    write_word(h, K(815185c), sp + 0x38, 8, 0);
    set(h, 4, read_word(h, K(8151860), reg(h, 24, K(8151860)) + 0x3d8, 8));
    set(h, 8, read_word(h, K(8151864), reg(h, 25, K(8151864)) + 0x3e8, 8));
    set(h, 5, x[8] - x[4]);
    set(h, 1, K(705b000));
    set(h, 1, x[1] + 0x806);
    set(h, 2, sp + 0x38);
    set(h, 3, sp + 0x2c);
    set(h, 0, reg(h, 19, K(815187c)));
    set(h, 30, K(8151884));
    h->result->stop = K(8700d6c);
}

/* Resume the real SecureDTGetProperty("TrustCache") at 81517AC. */
static void arm_protection_trust(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U value = reg(h, 0, K(81517ac));
    compare(h, value, 1, 32);
    if ((uint32_t)value == 1) {
        set(h, 8, read_word(h, K(81517b4), sp + 0x30, 4));
        compare(h, x[8], 0x10, 32);
        if ((uint32_t)x[8] != 0x10)
            stop(h, 4, K(8151990), K(8151990), 0);
        set(h, 28, read_word(h, K(81517c0), sp + 0x38, 8));
        set(h, 0, read_word(h, K(81517c4), x[28], 8));
        write_word(h, K(81517c8), sp + 0x48, 8, 0);
        set(h, 1, sp + 0x48);
        call_translate(h, K(81517d4));
        set(h, 8, read_word(h, K(81517d4), sp + 0x48, 8));
        compare(h, x[0], 0, 32);
        if ((uint32_t)x[0])
            set(h, 8, 0);
        set(h, 9, read_word(h, K(81517e0), reg(h, 20, K(81517e0)) + 0x38, 8));
        compare(h, x[8], x[9], 64);
        if (x[8] >= x[9]) {
            set(h, 9, read_word(h, K(8151814), x[28] + 8, 8));
        } else {
            set(h, 9, read_word(h, K(81517ec), reg(h, 26, K(81517ec)) + 0x18, 8));
            if (x[9]) {
                set(h, 10, read_word(h, K(81517f4), reg(h, 27, K(81517f4)) + 0x20, 8));
                set(h, 9, x[10] + x[9]);
                compare(h, x[8], x[9], 64);
                if (x[8] != x[9])
                    stop(h, 4, K(81519b4), K(81519b4), 0);
                set(h, 9, read_word(h, K(8151804), x[28] + 8, 8));
                set(h, 10, x[9] + x[10]);
                write_word(h, K(815180c), x[27] + 0x20, 8, x[10]);
            } else {
                write_word(h, K(815181c), x[26] + 0x18, 8, x[8]);
                set(h, 9, read_word(h, K(8151820), x[28] + 8, 8));
                write_word(h, K(8151824), reg(h, 27, K(8151824)) + 0x20, 8, x[9]);
            }
        }
        write_word(h, K(8151828), reg(h, 22, K(8151828)) + 0x28, 8, x[8]);
        write_word(h, K(815182c), reg(h, 23, K(815182c)) + 0x30, 8, x[9]);
    }
    arm_protection_extra(h);
}

/* The executable consumes the lookup's actual output slot without testing
 * its scalar result. Preserve that order even when an input lacks the node. */
static void arm_protection_lookup(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 19, read_word(h, K(815177c), sp + 0x40, 8));
    set(h, 24, K(7ad5000));
    set(h, 4, read_word(h, K(8151784), x[24] + 0x3d8, 8));
    set(h, 25, K(7ad5000));
    set(h, 8, read_word(h, K(815178c), x[25] + 0x3e8, 8));
    set(h, 5, x[8] - x[4]);
    set(h, 1, K(708d000));
    set(h, 1, x[1] + 0xc81);
    set(h, 2, sp + 0x38);
    set(h, 3, sp + 0x30);
    set(h, 0, x[19]);
    set(h, 30, K(81517ac));
    h->result->stop = K(8700d6c);
}

static void arm_protection(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8151668), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0xb0;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 28 - 2 * i;
        U address = sp + 0x50 + 0x10 * i;
        U pc = K(8151670) + 4 * i;
        save_caller(h, pc, address, first);
        save_caller(h, pc, address + 8, first - 1);
    }
    save_caller(h, K(8151684), sp + 0xa0, 29);
    save_caller(h, K(8151684), sp + 0xa8, 30);
    set(h, 29, sp + 0xa0);
    set(h, 8, UINT64_MAX);
    set(h, 9, K(7ad5000));
    write_word(h, K(8151694), x[9] + 0x490, 8, x[8]);
    set(h, 10, K(7a92000));
    set(h, 10, read_word(h, K(815169c), x[10] + 0xd28, 8));
    if (x[10]) {
        set(h, 8, K(7a92000));
        set(h, 8, read_word(h, K(81516a8), x[8] + 0xd10, 8));
        (void)adds(h, x[8], 1); /* CMN X8,#1 at 81516AC */
        if (!(h->state.cpu.nzcv & 4))
            write_word(h, K(81516b4), x[9] + 0x490, 8, x[8]);
    }
    set(h, 10, K(79d9000));
    set(h, 10, read_word(h, K(81516bc), x[10] + 0x10, 8));
    compare(h, x[10], x[8], 64);
    if (x[10] < x[8]) {
        write_word(h, K(81516c8), x[9] + 0x490, 8, x[10]);
        set(h, 8, x[10]);
    }
    set(h, 22, K(79d9000));
    write_word(h, K(81516d4), x[22] + 0x28, 8, 0);
    set(h, 23, K(79d9000));
    write_word(h, K(81516dc), x[23] + 0x30, 8, 0);
    set(h, 20, K(79d9000));
    write_word(h, K(81516e4), x[20] + 0x38, 8, x[8]);
    set(h, 21, K(79d9000));
    write_word(h, K(81516ec), x[21] + 0x40, 8, x[8]);
    set(h, 9, K(79d8000));
    set(h, 9, read_word(h, K(81516f4), x[9] + 0x960, 8));
    compare(h, x[9], 0, 64);
    if (!(h->state.cpu.nzcv & 4))
        compare(h, x[9], x[8], 64); /* CCMP ..., #2, NE */
    else
        h->state.cpu.nzcv = 2;
    if (!(h->state.cpu.nzcv & 2)) {
        write_word(h, K(8151704), x[20] + 0x38, 8, x[9]);
        set(h, 9, K(79d8000));
        set(h, 9, read_word(h, K(815170c), x[9] + 0x970, 8));
        if (x[9]) {
            compare(h, x[9], x[8], 64);
            if (x[9] < x[8])
                write_word(h, K(815171c), x[21] + 0x40, 8, x[9]);
        }
        set(h, 8, K(79d8000));
        set(h, 8, read_word(h, K(8151724), x[8] + 0x978, 8));
        if (x[8]) {
            set(h, 9, K(79d9000));
            set(h, 10, read_word(h, K(8151730), x[9] + 0x48, 8));
            compare(h, x[8], x[10], 64);
            if (x[8] > x[10])
                write_word(h, K(815173c), x[9] + 0x48, 8, x[8]);
        }
    }
    write_word(h, K(8151740), sp + 0x38, 8, 0);
    write_word(h, K(8151740), sp + 0x40, 8, 0);
    set(h, 8, K(7ad5000));
    set(h, 8, x[8] + 0x560);
    set(h, 9, read_word(h, K(815174c), x[8], 8));
    set(h, 26, K(79d9000));
    write_word(h, K(8151754), x[26] + 0x18, 8, x[9]);
    set(h, 8, read_word(h, K(8151758), x[8] + 0x10, 8));
    set(h, 27, K(79d9000));
    write_word(h, K(8151760), x[27] + 0x20, 8, x[8]);
    write_word(h, K(8151764), sp + 0x30, 4, 0);
    set(h, 1, K(708d000));
    set(h, 1, x[1] + 0xc6f);
    set(h, 2, sp + 0x40);
    set(h, 0, 0);
    set(h, 30, K(815177c));
    h->result->stop = K(8700a50);
}

#endif
