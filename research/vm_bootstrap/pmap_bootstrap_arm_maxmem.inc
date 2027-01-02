#ifndef PMAP_BOOTSTRAP_ARM_MAXMEM_INC
#define PMAP_BOOTSTRAP_ARM_MAXMEM_INC

/* PE_get_default resumes after real DT calls. Its guest frame retains the
 * caller's X19..X22 and PAC LR, including typed opaque caller registers. */
static void arm_maxmem_default_return(Context *h) {
    U sp = h->state.cpu.sp;
    restore_caller(h, K(8701b98), sp + 0x40, 29);
    restore_caller(h, K(8701b98), sp + 0x48, 30);
    restore_caller(h, K(8701b9c), sp + 0x30, 20);
    restore_caller(h, K(8701b9c), sp + 0x38, 19);
    restore_caller(h, K(8701ba0), sp + 0x20, 22);
    restore_caller(h, K(8701ba0), sp + 0x28, 21);
    h->state.cpu.sp += 0x50;
    h->result->stop = cpu_action(h, 18, K(8701ba8), UINT64_C(0xd65f0fff));
    h->result->returned = 1;
}

/* Resume after the actual memcpy, if a suitable DT property was present. */
static void arm_maxmem_default_copied(Context *h) {
    set(h, 0, 1); /* 8701B94 */
    arm_maxmem_default_return(h);
}

/* Resume after IODTGetDefault when SecureDTLookupEntry did not find /defaults. */
static void arm_maxmem_default_iokit(Context *h) {
    U value = reg(h, 0, K(8701b7c));
    compare(h, value, 0, 32);
    set(h, 0, (uint32_t)value == 0); /* CSET W0, EQ at 8701B80 */
    arm_maxmem_default_return(h);
}

static void arm_maxmem_default_property(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U value = reg(h, 0, K(8701b50));
    compare(h, value, 1, 32);
    if ((uint32_t)value == 1) {
        set(h, 2, read_word(h, K(8701b58), sp + 0xc, 4));
        U maximum = reg(h, 20, K(8701b5c));
        compare(h, x[2], maximum, 32);
        if ((uint32_t)x[2] <= (uint32_t)maximum) {
            set(h, 1, read_word(h, K(8701b88), sp + 0x10, 8));
            set(h, 0, reg(h, 19, K(8701b8c)));
            set(h, 30, K(8701b94));
            h->result->stop = K(7fc0a50); /* real memcpy; no supplied result */
            return;
        }
    }
    set(h, 0, 0); /* 8701B64; retain the executed CMP's flags */
    arm_maxmem_default_return(h);
}

static void arm_maxmem_default_lookup(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U value = reg(h, 0, K(8701b20));
    compare(h, value, 1, 32);
    if ((uint32_t)value != 1) {
        set(h, 0, reg(h, 21, K(8701b6c)));
        set(h, 1, reg(h, 19, K(8701b70)));
        set(h, 2, reg(h, 20, K(8701b74)));
        set(h, 30, K(8701b7c));
        h->result->stop = K(85f25fc); /* real IODTGetDefault boundary */
        return;
    }
    set(h, 0, read_word(h, K(8701b28), sp + 0x18, 8));
    set(h, 8, K(7ad5000));
    set(h, 4, read_word(h, K(8701b30), x[8] + 0x3d8, 8));
    set(h, 8, K(7ad5000));
    set(h, 8, read_word(h, K(8701b38), x[8] + 0x3e8, 8));
    set(h, 5, x[8] - x[4]);
    set(h, 2, sp + 0x10);
    set(h, 3, sp + 0xc);
    set(h, 1, reg(h, 21, K(8701b48)));
    set(h, 30, K(8701b50));
    h->result->stop = K(8700d6c);
}

static void arm_maxmem_default(Context *h) {
    set(h, 30, cpu_action(h, 17, K(8701ae0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x50;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8701ae8), sp + 0x20, 22);
    save_caller(h, K(8701ae8), sp + 0x28, 21);
    save_caller(h, K(8701aec), sp + 0x30, 20);
    save_caller(h, K(8701aec), sp + 0x38, 19);
    save_caller(h, K(8701af0), sp + 0x40, 29);
    save_caller(h, K(8701af0), sp + 0x48, 30);
    set(h, 29, sp + 0x40);
    set(h, 20, reg(h, 2, K(8701af8)));
    set(h, 19, reg(h, 1, K(8701afc)));
    set(h, 21, reg(h, 0, K(8701b00)));
    write_word(h, K(8701b04), sp + 0x10, 8, 0);
    write_word(h, K(8701b04), sp + 0x18, 8, 0);
    write_word(h, K(8701b08), sp + 0xc, 4, 0);
    set(h, 1, K(70af000));
    set(h, 1, h->state.cpu.x[1] + 0x8dc);
    set(h, 2, sp + 0x18);
    set(h, 0, 0);
    set(h, 30, K(8701b20));
    h->result->stop = K(8700a50);
}

/* Shared actual arm_init suffix after selection of the byte limit in X19. */
static void arm_maxmem_finish(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(814fb14), reg(h, 21, K(814fb14)), 4));
    set(h, 8, x[8] + (x[8] << 1));
    set(h, 8, x[8] << 1);
    set(h, 9, K(ab81000));
    write_word(h, K(814fb24), x[9] + 0xb38, 8, x[8]);
    set(h, 8, read_word(h, K(814fb28), reg(h, 20, K(814fb28)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705b000));
    set(h, 1, x[1] + 0x592);
    set(h, 2, K(ab81000));
    set(h, 2, x[2] + 0xec4);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(814fb4c));
    tunable_parser(h);
    h->result->stop = K(814fb4c);
}

static void arm_maxmem_after_default(Context *h) {
    if ((uint32_t)reg(h, 0, K(814faf8)))
        set(h, 19, read_word(h, K(814fb10), h->state.cpu.sp + 0x38, 4));
    else
        set(h, 19, 0); /* 814FAFC */
    arm_maxmem_finish(h);
}

static void arm_maxmem(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(814fac0), reg(h, 20, K(814fac0)) + 0x568, 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(705b000));
    set(h, 1, x[1] + 0x580);
    set(h, 2, h->state.cpu.sp + 0x3c);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(814fae0));
    tunable_parser(h);
    if ((uint32_t)reg(h, 0, K(814fae0))) {
        set(h, 8, read_word(h, K(814fb04), h->state.cpu.sp + 0x3c, 4));
        set(h, 19, x[8] << 20);
        arm_maxmem_finish(h);
        return;
    }
    set(h, 0, K(705b000));
    set(h, 0, x[0] + 0x587);
    set(h, 1, h->state.cpu.sp + 0x38);
    set(h, 2, 4);
    set(h, 30, K(814faf8));
    h->result->stop = K(8701ae0);
}

#endif
