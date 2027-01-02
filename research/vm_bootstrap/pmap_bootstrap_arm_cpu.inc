#ifndef PMAP_BOOTSTRAP_ARM_CPU_INC
#define PMAP_BOOTSTRAP_ARM_CPU_INC

/* cpu_init's real first-entry boot-CPU path. The thread/CPU association,
 * CPU fields and architectural register reads belong to the live caller.
 * Keep this frame pending while do_cacheid executes at its true entry. */
static void arm_cpu_init(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8152fbc), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8152fc4), sp + 0x10, 20);
    save_caller(h, K(8152fc4), sp + 0x18, 19);
    save_caller(h, K(8152fc8), sp + 0x20, 29);
    save_caller(h, K(8152fc8), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    set(h, 9, 0xc);
    set(h, 9, (uint32_t)x[9] | UINT32_C(0x01000000));
    set(h, 8, cpu_action(h, 8, K(8152fd8), UINT64_C(0xd538d088)));
    set(h, 19, read_word(h, K(8152fdc), x[8] + 0x1a0, 8));
    set(h, 10, read_word(h, K(8152fe0), x[19] + 4, 4));
    compare(h, x[10], x[9], 32);
    if (h->state.cpu.nzcv & 4) {
        h->result->stop = K(81530c4);
        return;
    }
    write_word(h, K(8152fec), x[19] + 4, 4, x[9]);
    set(h, 9, x[19] + 0x110);
    write_word(h, K(8152ff4), x[19] + 0x110, 8, x[9]);
    write_word(h, K(8152ff4), x[19] + 0x118, 8, x[9]);
    set(h, 9, K(700d000));
    h->state.cpu.q[0] = read_word(h, K(8152ffc), x[9] + 0x958, 8);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    write_word(h, K(8153000), x[19] + 0x138, 8, h->state.cpu.q[0]);
    set(h, 9, 0x144);
    write_word(h, K(8153008), x[19] + 0x120, 8, 0);
    set(h, 10, UINT64_MAX);
    write_word(h, K(8153010), x[19] + 0x140, 8, x[9]);
    write_word(h, K(8153010), x[19] + 0x148, 8, x[10]);
    set(h, 9, K(ab4c630));
    compare(h, x[19], x[9], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        h->result->stop = K(8153024);
        return;
    }
    h->result->stop = K(8153034);
}

static void arm_cpu_id(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, cpu_action(h, 8, K(8153034), UINT64_C(0xd5380008)));
    set(h, 9, 0xd);
    set(h, 8, ((uint32_t)x[8] & ~UINT32_C(0x000f0000)) | ((uint32_t)x[9] << 16));
    set(h, 9, K(7a64000));
    write_word(h, K(8153044), x[9] + 0xc54, 4, x[8]);
    set(h, 8, K(abeb9d0));
    h->state.cpu.q[0] = UINT64_C(0x0000000100000001);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    write_word(h, K(8153054), x[8], 8, h->state.cpu.q[0]);
    set(h, 9, 1);
    write_word(h, K(815305c), x[8] + 8, 4, x[9]);
    set(h, 30, K(8153064));
    h->result->stop = K(8154464);
}

/* Resume only after the actual do_cacheid return into the same cpu_init
 * frame. ID_AA64DFR0 is read from the action bus, not inferred from MIDR. */
static void arm_cpu_after_cache(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, cpu_action(h, 8, K(8153064), UINT64_C(0xd5380508)));
    U test = x[8] & 15;
    h->state.cpu.nzcv = test ? 0 : 4;
    h->state.cpu.nzcv_known = 1;
    if (test) {
        U lane = (uint32_t)x[8];
        h->state.cpu.q[0] = lane | (lane << 32);
        h->state.cpu.q[1] = 0;
        h->state.q_known_mask |= 1;
        set(h, 8, K(700d000));
        h->state.cpu.q[2] = read_word(h, K(8153078), x[8] + 0xba8, 8);
        h->state.cpu.q[3] = 0;
        h->state.q_known_mask |= 2;
        U shifted = 0;
        for (unsigned i = 0; i < 2; ++i) {
            uint32_t value = (uint32_t)(h->state.cpu.q[0] >> (32 * i));
            int shift = (int8_t)(h->state.cpu.q[2] >> (32 * i));
            if (shift >= 0)
                value = shift < 32 ? value << shift : 0;
            else
                value = shift > -32 ? value >> -shift : 0;
            shifted |= (U)value << (32 * i);
        }
        h->state.cpu.q[0] = shifted;
        h->state.cpu.q[1] = 0;
        h->state.cpu.q[2] = UINT64_C(0x0000000f0000000f);
        h->state.cpu.q[3] = 0;
        h->state.cpu.q[0] &= h->state.cpu.q[2];
        h->state.cpu.q[2] = UINT64_C(0x0000000100000001);
        U incremented = 0;
        for (unsigned i = 0; i < 2; ++i) {
            uint32_t value = (uint32_t)(h->state.cpu.q[0] >> (32 * i));
            incremented |= (U)(uint32_t)(value + 1) << (32 * i);
        }
        h->state.cpu.q[0] = incremented;
        set(h, 8, K(abeb000));
        write_word(h, K(8153094), x[8] + 0x9c8, 8, h->state.cpu.q[0]);
    }
    set(h, 8, K(7a64000));
    set(h, 8, read_word(h, K(815309c), x[8] + 0xc56, 2));
    set(h, 8, x[8] & 15);
    compare(h, x[8], 0xc, 32);
    if (h->state.cpu.nzcv & 4) {
        set(h, 8, 1);
    } else {
        compare(h, x[8], 0xd, 32);
        if (!(h->state.cpu.nzcv & 4)) {
            h->result->stop = K(8153110);
            return;
        }
        set(h, 8, 2);
    }
    write_word(h, K(81530c0), reg(h, 19, K(81530c0)) + 8, 4, x[8]);
    write_word(h, K(81530c0), x[19] + 0xc, 4, 0);
    write_word(h, K(81530c4), x[19] + 0x288, 8, 0);
    write_word(h, K(81530c8), x[19] + 0x298, 8, 0);
    write_word(h, K(81530cc), x[19] + 0x2a8, 8, 0);
    set(h, 8, 1);
    write_word(h, K(81530d4), x[19] + 0x61, 1, x[8]);
    set(h, 8, read_word(h, K(81530d8), x[19] + 0x1d4, 4));
    write_word(h, K(81530dc), x[19] + 0x1d8, 4, x[8]);
    write_word(h, K(81530e0), x[19] + 0x1d4, 4, 0);
    set(h, 8, K(abeb000));
    set(h, 8, read_word(h, K(81530e8), x[8] + 0xe38, 1));
    compare(h, x[8], 1, 32);
    if (h->state.cpu.nzcv & 4) {
        set(h, 30, K(81530f8));
        h->result->stop = K(8168ab4);
        return;
    }
    set(h, 0, reg(h, 19, K(81530f8)));
    U sp = h->state.cpu.sp;
    restore_caller(h, K(81530fc), sp + 0x20, 29);
    restore_caller(h, K(81530fc), sp + 0x28, 30);
    restore_caller(h, K(8153100), sp + 0x10, 20);
    restore_caller(h, K(8153100), sp + 0x18, 19);
    h->state.cpu.sp += 0x30;
    set(h, 30, cpu_action(h, 22, K(8153108), UINT64_C(0xd50323ff)));
    h->result->stop = K(81679ac);
}

#endif
