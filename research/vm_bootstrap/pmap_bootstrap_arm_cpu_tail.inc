#ifndef PMAP_BOOTSTRAP_ARM_CPU_TAIL_INC
#define PMAP_BOOTSTRAP_ARM_CPU_TAIL_INC

/* Actual leaf kpc_get_running@812C5E8..812C684. Its result comes from
 * the current software KPC state, including all target CCMP/CSEL effects. */
static void arm_cpu_tail_kpc_running(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, K(abeb000));
    set(h, 8, read_word(h, K(812c5f0), x[8] + 0xe20, 4));
    set(h, 9, (uint32_t)x[8] & 1);
    set(h, 10, K(abea000));
    set(h, 10, read_word(h, K(812c5fc), x[10] + 8, 4));
    set(h, 11, K(abea000));
    set(h, 11, read_word(h, K(812c604), x[11] + 0x10, 1));
    set(h, 12, x[11] ^ 0xff);
    compare(h, x[10], 1, 32);
    set(h, 13, 0xff);
    if (h->state.cpu.nzcv & 4)
        set(h, 12, x[13]);
    set(h, 13, (uint32_t)x[8] & 2);
    set(h, 14, K(abeb000));
    set(h, 14, read_word(h, K(812c620), x[14] + 0xe28, 8));
    set(h, 15, (uint32_t)~x[14]);
    U bits = x[15] & x[12];
    h->state.cpu.nzcv = (bits >> 63 ? 8 : 0) | (!bits ? 4 : 0);
    h->state.cpu.nzcv_known = 1;
    if (h->state.cpu.nzcv & 4)
        compare(h, x[13], 0, 32);
    else
        h->state.cpu.nzcv = 4;
    set(h, 12, 2);
    set(h, 12, ((uint32_t)x[12] & ~UINT32_C(1)) | ((uint32_t)x[8] & 1));
    set(h, 8, h->state.cpu.nzcv & 4 ? (uint32_t)x[9] : (uint32_t)x[12]);
    set(h, 9, K(abea000));
    set(h, 9, read_word(h, K(812c640), x[9], 8));
    set(h, 12, K(abea000));
    set(h, 12, read_word(h, K(812c648), x[12] + 0xc, 4));
    set(h, 14, (uint32_t)~x[14]);
    bits = x[14] & x[11];
    h->state.cpu.nzcv = (bits >> 63 ? 8 : 0) | (!bits ? 4 : 0);
    if (h->state.cpu.nzcv & 4)
        compare(h, x[13], 0, 32);
    else
        h->state.cpu.nzcv = 4;
    set(h, 13, (uint32_t)x[8] | 4);
    set(h, 13, h->state.cpu.nzcv & 4 ? (uint32_t)x[8] : (uint32_t)x[13]);
    compare(h, x[11], 0, 64);
    set(h, 11, h->state.cpu.nzcv & 4 ? (uint32_t)x[8] : (uint32_t)x[13]);
    compare(h, x[12], 0, 32);
    if (!(h->state.cpu.nzcv & 4))
        set(h, 11, (uint32_t)x[8]);
    compare(h, x[9], 0, 64);
    set(h, 9, h->state.cpu.nzcv & 4 ? (uint32_t)x[8] : (uint32_t)x[11]);
    compare(h, x[10], 0, 32);
    set(h, 0, h->state.cpu.nzcv & 4 ? (uint32_t)x[9] : (uint32_t)x[8]);
    U next = reg(h, 30, K(812c680));
    if (next != K(81679e0))
        stop(h, 4, next, next, 0);
}

/* mt_cpu_up -> mt_cpu_run, inlined fixed-counter setup and core_set_enabled.
 * Read current PMCR state and issue all real writes through the action bus.
 * The normal cold KPC state naturally selects the fixed-counter-only return. */
static void arm_cpu_tail(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(81679ac), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(81679b0), sp, 29);
    save_caller(h, K(81679b0), sp + 8, 30);
    set(h, 29, sp);
    set(h, 8, read_word(h, K(81679b8), reg(h, 0, K(81679b8)) + 0x240, 8));
    (void)cpu_action(h, 32, K(81679bc), UINT64_C(0xd51af008));
    set(h, 8, read_word(h, K(81679c0), x[0] + 0x248, 8));
    (void)cpu_action(h, 32, K(81679c4), UINT64_C(0xd51af108));
    h->result->stop = K(81679c8);
}

/* Independently resumable at the actual first hardware read. */
static void arm_cpu_tail_modes(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, cpu_action(h, 8, K(81679c8), UINT64_C(0xd539f108)));
    set(h, 9, UINT32_C(0x03030303));
    set(h, 8, x[8] | x[9]);
    (void)cpu_action(h, 32, K(81679d4), UINT64_C(0xd519f108));
    (void)cpu_action(h, 32, K(81679d8), UINT64_C(0xd519f748));
    set(h, 30, K(81679e0));
    arm_cpu_tail_kpc_running(h);
    h->result->stop = K(81679e0);
}

/* Independently resumable at the actual second hardware read, in the
 * same signed frame. No PMCR input or successful write is synthesized. */
static void arm_cpu_tail_enable(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, cpu_action(h, 8, K(81679e0), UINT64_C(0xd539f008)));
    set(h, 9, 0x3403);
    set(h, 9, (uint32_t)x[9] | UINT32_C(0x07000000));
    set(h, 8, x[8] | x[9]);
    set(h, 9, (uint32_t)x[0] & 6);
    if (x[9]) {
        h->result->stop = K(81679f8);
        return;
    }
    (void)cpu_action(h, 32, K(8167a80), UINT64_C(0xd519f008));
    restore_caller(h, K(8167a84), sp, 29);
    restore_caller(h, K(8167a84), sp + 8, 30);
    h->state.cpu.sp += 0x10;
    U next = cpu_action(h, 18, K(8167a88), UINT64_C(0xd65f0fff));
    if (next != K(814fabc))
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8167a88));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
