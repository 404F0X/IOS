#ifndef PMAP_BOOTSTRAP_ARM_CACHE_INC
#define PMAP_BOOTSTRAP_ARM_CACHE_INC

/* do_cacheid, 21G93 8154464..81546E8.  MPIDR selects an actual published
 * topology row. CLIDR and each selector-dependent CCSIDR come from the bus;
 * no cache geometry or architectural register value is installed here.
 * Action 32 selects the cache and 33 synchronizes the selector. */
static void arm_cache_return(Context *h, U caller);

static void arm_cache_init(Context *h) {
    U *x = h->state.cpu.x;
    if (!h->state.cpu.sp_known)
        stop(h, 5, K(8154464), 31, 8);
    U caller = reg(h, 30, K(8154464));
    set(h, 30, cpu_action(h, 17, K(8154464), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x40;
    U sp = h->state.cpu.sp;
    save_caller(h, K(815446c), sp + 0x20, 20);
    save_caller(h, K(815446c), sp + 0x28, 19);
    save_caller(h, K(8154470), sp + 0x30, 29);
    save_caller(h, K(8154470), sp + 0x38, 30);
    set(h, 29, sp + 0x30);
    set(h, 9, K(7a65000));
    set(h, 9, x[9] + 0x23c);
    set(h, 8, read_word(h, K(8154480), x[9] + 0x14, 8));
    set(h, 11, cpu_action(h, 8, K(8154484), UINT64_C(0xd53800ab)));
    set(h, 10, read_word(h, K(8154488), x[9], 4));
    if (!(uint32_t)x[10]) {
        set(h, 9, UINT32_MAX);
    } else {
        set(h, 9, 0);
        set(h, 11, (uint32_t)x[11] & 0xffff);
        set(h, 12, K(7a65000));
        set(h, 12, read_word(h, K(815449c), x[12] + 0x250, 8));
        set(h, 12, x[12] + 4);
        for (;;) {
            set(h, 13, read_word(h, K(81544a4), x[12], 4));
            compare(h, x[13], x[11], 32);
            if (h->state.cpu.nzcv & 4)
                break;
            set(h, 9, x[9] + 1);
            set(h, 12, x[12] + 0x78);
            compare(h, x[10], x[9], 64);
            if (h->state.cpu.nzcv & 4) {
                set(h, 9, UINT32_MAX);
                break;
            }
        }
    }
    set(h, 10, 0x78);
    set(h, 8, x[9] * x[10] + x[8]);
    set(h, 9, read_word(h, K(81544cc), x[8] + 0x10, 4));
    set(h, 8, 1);
    set(h, 8, (uint32_t)((uint32_t)x[8] << (x[9] & 31)));
    set(h, 10, K(abeb000));
    set(h, 10, x[10] + 0x928);
    /* LDSETALB: serialized single-CPU bus read/OR/write. Publish W11 only
     * after the write succeeds, retaining the instruction's faulting CPU. */
    U previous = read_word(h, K(81544e0), x[10], 1);
    write_word(h, K(81544e0), x[10], 1, (previous | x[8]) & 0xff);
    set(h, 11, previous);
    uint32_t tested = (uint32_t)x[8] & (uint32_t)x[11];
    h->state.cpu.nzcv = (tested >> 31 ? 8 : 0) | (!tested ? 4 : 0);
    h->state.cpu.nzcv_known = 1;
    if (!(h->state.cpu.nzcv & 4)) {
        arm_cache_return(h, caller);
        return;
    }
    set(h, 8, 0x30);
    set(h, 10, K(abeb000));
    set(h, 10, x[10] + 0x92c);
    set(h, 19, x[9] * x[8] + x[10]);
    h->result->stop = K(81544fc);
}

static void arm_cache_geometry(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 14, cpu_action(h, 8, K(81544fc), UINT64_C(0xd539002e)));
    set(h, 8, K(7a64000));
    if (!(uint32_t)x[11])
        write_word(h, K(8154508), x[8] + 0xc58, 8, x[19]);
    set(h, 11, 0);
    cpu_action(h, 32, K(8154510), UINT64_C(0xd51a000b));
    cpu_action(h, 33, K(8154514), UINT64_C(0xd5033fdf));
    set(h, 16, cpu_action(h, 8, K(8154518), UINT64_C(0xd5390010)));
    set(h, 11, (uint32_t)x[14] & 7);
    compare(h, x[11], 4, 32);
    set(h, 13, (h->state.cpu.nzcv & 4) ? 1 : 0);
    set(h, 11, 0x30);
    set(h, 12, x[9] * x[11] + x[10]);
    write_word(h, K(8154530), x[12] + 4, 4, x[13]);
    set(h, 12, x[12] + 4);
    set(h, 11, (x[16] >> 28) & 0xf);
    set(h, 11, (uint32_t)(x[11] - 1));
    compare(h, x[11], 7, 32);
    if ((uint32_t)x[11] > 7) {
        set(h, 2, 4);
    } else {
        set(h, 15, K(7015000));
        set(h, 15, x[15] + 0x634);
        set(h, 2, read_word(h, K(815454c), x[15] + ((uint32_t)x[11] << 2), 4));
    }
    set(h, 11, 0x30);
    set(h, 11, x[9] * x[11] + x[10]);
    set(h, 17, (uint32_t)x[16] & 7);
    set(h, 15, 0x10);
    set(h, 17, (uint32_t)((uint32_t)x[15] << (x[17] & 31)));
    set(h, 0, ((uint32_t)x[16] >> 3) & 0x3ff);
    set(h, 3, (uint32_t)(x[0] + 1));
    set(h, 16, ((uint32_t)x[16] >> 13) & 0x7fff);
    set(h, 16, (uint32_t)(x[17] * x[16] + x[17]));
    set(h, 1, (uint32_t)(x[16] * x[3]));
    write_word(h, K(8154580), x[11] + 8, 4, x[1]);
    set(h, 11, x[11] + 8);
    set(h, 0, x[11]);
    write_word(h, K(8154588), x[0] + 0x14, 4, x[17]);
    set(h, 0, x[0] + 0x14);
    set(h, 17, x[11]);
    write_word(h, K(8154590), x[17] + 0x18, 4, x[3]);
    set(h, 17, x[17] + 0x18);
    write_word(h, K(8154594), x[11] + 0x10, 4, x[2]);
    set(h, 16, x[11]);
    write_word(h, K(815459c), x[16] + 8, 4, x[1]);
    set(h, 16, x[16] + 8);
    set(h, 2, (uint32_t)x[14] & 0x1c0);
    compare(h, x[2], 0x100, 32);
    if (h->state.cpu.nzcv & 4) {
        set(h, 14, 4); /* Select L3 data/unified. */
    } else {
        set(h, 2, ((uint32_t)x[14] >> 3) & 7);
        set(h, 14, 2); /* Select L2 data/unified. */
        compare(h, x[2], 4, 32);
        if (!(h->state.cpu.nzcv & 4)) {
            compare(h, x[2], 2, 32);
            if (!(h->state.cpu.nzcv & 4))
                goto cache_no_outer;
        }
    }
    cpu_action(h, 32, K(81545cc), UINT64_C(0xd51a000e));
    cpu_action(h, 33, K(81545d0), UINT64_C(0xd5033fdf));
    set(h, 13, cpu_action(h, 8, K(81545d4), UINT64_C(0xd539000d)));
    set(h, 14, (uint32_t)x[13] & 7);
    set(h, 14, (uint32_t)((uint32_t)x[15] << (x[14] & 31)));
    write_word(h, K(81545e0), x[0], 4, x[14]);
    set(h, 15, ((uint32_t)x[13] >> 3) & 0x3ff);
    set(h, 15, (uint32_t)(x[15] + 1));
    write_word(h, K(81545ec), x[17], 4, x[15]);
    set(h, 13, ((uint32_t)x[13] >> 13) & 0x7fff);
    set(h, 13, (uint32_t)(x[14] * x[13] + x[14]));
    set(h, 14, (uint32_t)(x[13] * x[15]));
    set(h, 15, 0x30);
    set(h, 9, x[9] * x[15] + x[10]);
    set(h, 10, read_word(h, K(8154604), x[16], 4));
    write_word(h, K(8154608), x[9] + 0x28, 4, x[14]);
    write_word(h, K(8154608), x[9] + 0x2c, 4, x[10]);
    write_word(h, K(815460c), x[9] + 0x24, 4, x[14]);
    set(h, 9, (uint32_t)x[13] >> 14);
    set(h, 10, K(ab81000));
    write_word(h, K(8154618), x[10] + 0xb40, 4, x[9]);
    set(h, 13, read_word(h, K(815461c), x[12], 4));
    if ((uint32_t)x[13])
        goto cache_finish;
    goto cache_instruction;

cache_no_outer:
    set(h, 12, 0x30);
    set(h, 9, x[9] * x[12] + x[10]);
    write_word(h, K(81546d8), x[9] + 0x28, 4, x[1]);
    write_word(h, K(81546d8), x[9] + 0x2c, 4, x[1]);
    write_word(h, K(81546dc), x[9] + 0x24, 4, 0);
    if ((uint32_t)x[13])
        goto cache_finish;

cache_instruction:
    set(h, 9, 1);
    cpu_action(h, 32, K(8154628), UINT64_C(0xd51a0009));
    cpu_action(h, 33, K(815462c), UINT64_C(0xd5033fdf));
    set(h, 9, cpu_action(h, 8, K(8154630), UINT64_C(0xd5390009)));
    set(h, 10, (uint32_t)x[9] & 7);
    set(h, 12, 0x10);
    set(h, 10, (uint32_t)((uint32_t)x[12] << (x[10] & 31)));
    set(h, 12, ((uint32_t)x[9] >> 3) & 0x3ff);
    set(h, 9, ((uint32_t)x[9] >> 13) & 0x7fff);
    set(h, 9, (uint32_t)(x[10] * x[9] + x[10]));
    set(h, 9, (uint32_t)(x[9] * x[12] + x[9]));
    write_word(h, K(8154650), x[11], 4, x[9]);

cache_finish:
    set(h, 8, read_word(h, K(8154654), x[8] + 0xc58, 8));
    compare(h, reg(h, 19, K(8154658)), x[8], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        set(h, 20, K(abeb000));
        set(h, 20, x[20] + 0x918);
        set(h, 0, x[20]);
        set(h, 30, K(8154670));
        stop(h, 4, K(802dc10), K(802dc10), 0);
    }
    set(h, 8, 1);
    write_word(h, K(81546bc), x[19], 4, x[8]);

    arm_cache_return(h, K(8153064));
}

static void arm_cache_return(Context *h, U caller) {
    U sp = h->state.cpu.sp;
    restore_caller(h, K(81546c0), sp + 0x30, 29);
    restore_caller(h, K(81546c0), sp + 0x38, 30);
    restore_caller(h, K(81546c4), sp + 0x20, 20);
    restore_caller(h, K(81546c4), sp + 0x28, 19);
    h->state.cpu.sp += 0x40;
    U next = cpu_action(h, 18, K(81546cc), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = h->state.cpu.x[0]; /* void callback: X0 may be unused. */
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
