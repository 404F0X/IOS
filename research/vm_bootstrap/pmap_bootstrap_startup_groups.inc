#ifndef PMAP_BOOTSTRAP_STARTUP_GROUPS_INC
#define PMAP_BOOTSTRAP_STARTUP_GROUPS_INC

/* lck_grp_init_flags, 21G93 early-startup path. Both callers retain their
 * own LR and live stack; the compact-ID helper returns here through 802B660. */
static void startup_lock_group_flags(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(802b5d0));
    set(h, 30, cpu_action(h, 17, K(802b5d0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x30;
    U sp = h->state.cpu.sp;
    save_caller(h, K(802b5d4), sp, 22);
    save_caller(h, K(802b5d4), sp + 8, 21);
    save_caller(h, K(802b5d8), sp + 0x10, 20);
    save_caller(h, K(802b5d8), sp + 0x18, 19);
    save_caller(h, K(802b5dc), sp + 0x20, 29);
    save_caller(h, K(802b5dc), sp + 0x28, 30);
    set(h, 29, sp + 0x20);
    set(h, 20, reg(h, 2, K(802b5e4)));
    set(h, 19, reg(h, 0, K(802b5e8)));
    write_word(h, K(802b5ec), x[0] + 0x54, 4, 0);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= UINT64_C(1);
    for (unsigned i = 0; i < 5; ++i) {
        U address = x[0] + 0x44 - 16 * i;
        write_word(h, K(802b5f4) + 4 * i, address, 8, 0);
        write_word(h, K(802b5f4) + 4 * i, address + 8, 8, 0);
    }
    set(h, 8, 1);
    set(h, 0, x[0] + 0x18);
    write_word(h, K(802b610), x[19], 4, x[8]);
    set(h, 2, 0x40);
    set(h, 30, K(802b61c));
    startup_strlcpy(h);
    set(h, 22, K(7a92000));
    set(h, 8, read_word(h, K(802b620), x[22] + 0xe04, 4));
    set(h, 21, K(ab2c000));
    set(h, 21, x[21] + 0x400);
    compare(h, x[8], 4, 32);
    if (x[8] >= 4) {
        set(h, 8, 0);
        stop(h, 3, K(802b638), UINT64_C(0xd538d081), 0);
    }
    set(h, 0, K(ab2c000));
    set(h, 0, x[0] + 0x338);
    set(h, 1, 0xffff);
    set(h, 2, x[19]);
    set(h, 30, K(802b660));
    startup_compact_id(h);
    set(h, 8, (uint32_t)x[0] | (uint32_t)x[20]);
    write_word(h, K(802b664), x[19] + 4, 4, x[8]);
    set(h, 8, read_word(h, K(802b668), x[22] + 0xe04, 4));
    compare(h, x[8], 4, 32);
    if (x[8] >= 4)
        stop(h, 3, K(802b674), UINT64_C(0xd538d081), 0);
    set(h, 0, x[19]);
    restore_caller(h, K(802b690), sp + 0x20, 29);
    restore_caller(h, K(802b690), sp + 0x28, 30);
    restore_caller(h, K(802b694), sp + 0x10, 20);
    restore_caller(h, K(802b694), sp + 0x18, 19);
    restore_caller(h, K(802b698), sp, 22);
    restore_caller(h, K(802b698), sp + 8, 21);
    h->state.cpu.sp += 0x30;
    U next = cpu_action(h, 18, K(802b69c), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

/* The first LOCKS callback publishes the defaults, registers the real
 * compatibility group, then clears its actual compact-ID slot. */
static void startup_lock_defaults(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(872ff20));
    trace_leaf_enter(h, K(872ff20), caller);
    set(h, 8, K(79d1000));
    set(h, 9, read_word(h, K(872ff30), x[8] + 0xd08, 4));
    set(h, 8, K(79d1000));
    if (x[9] & 2) {
        set(h, 10, read_word(h, K(872ff3c), x[8] + 0xc48, 4));
        set(h, 10, (uint32_t)x[10] | UINT32_C(0x10000));
        write_word(h, K(872ff44), x[8] + 0xc48, 4, x[10]);
    }
    set(h, 10, read_word(h, K(872ff48), x[8] + 0xc48, 4));
    set(h, 11, (uint32_t)x[9] << 14);
    set(h, 11, (uint32_t)x[11] & UINT32_C(0x20000));
    set(h, 11, (uint32_t)x[11] | (uint32_t)x[10]);
    set(h, 10, (uint32_t)x[9] & 1);
    set(h, 2, (uint32_t)x[11] | ((uint32_t)x[10] << 18));
    set(h, 11, 9);
    uint32_t tested = (uint32_t)x[9] & (uint32_t)x[11];
    h->state.cpu.nzcv = (tested >> 31 ? 8 : 0) | (!tested ? 4 : 0);
    h->state.cpu.nzcv_known = 1;
    if (tested)
        write_word(h, K(872ff6c), x[8] + 0xc48, 4, x[2]);
    set(h, 8, K(79d1000));
    write_word(h, K(872ff74), x[8] + 0xcc0, 4, x[10]);
    set(h, 0, K(abc5000));
    set(h, 0, x[0] + 0x8d4);
    set(h, 1, K(704e000));
    set(h, 1, x[1] + 0x333);
    set(h, 30, K(872ff8c));
    startup_lock_group_flags(h);
    set(h, 8, K(ab2c000));
    set(h, 8, read_word(h, K(872ff90), x[8] + 0x338, 8));
    write_word(h, K(872ff94), x[8], 8, 0);
    trace_return(h, K(872ff98), K(872ff9c), caller);
    h->result->value = reg(h, 0, K(872ff9c));
    h->result->stop = caller;
    h->result->returned = 1;
}

/* Static lock attributes have a plain RET and no additional stack frame. */
static void startup_lock_attr(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(872fef4), reg(h, 0, K(872fef4)), 8));
    set(h, 9, K(79d1000));
    set(h, 9, read_word(h, K(872fefc), x[9] + 0xcc0, 4));
    write_word(h, K(872ff00), x[8], 4, x[9]);
    set(h, 10, read_word(h, K(872ff04), x[0] + 8, 4));
    set(h, 9, (uint32_t)x[10] | (uint32_t)x[9]);
    write_word(h, K(872ff0c), x[8], 4, x[9]);
    set(h, 10, read_word(h, K(872ff10), x[0] + 0xc, 4));
    set(h, 9, (uint32_t)x[9] & ~(uint32_t)x[10]);
    write_word(h, K(872ff18), x[8], 4, x[9]);
    h->result->value = reg(h, 0, K(872ff1c));
    h->result->stop = reg(h, 30, K(872ff1c));
    h->result->returned = 1;
}

/* Static group registration tail-calls the same real initializer. */
static void startup_lock_group(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(872ffa0));
    set(h, 8, read_word(h, K(872ffa4), reg(h, 0, K(872ffa4)), 8));
    set(h, 1, x[0] + 8);
    set(h, 9, read_word(h, K(872ffac), x[0] + 0x48, 4));
    set(h, 10, K(79d1000));
    set(h, 10, read_word(h, K(872ffb4), x[10] + 0xc48, 4));
    set(h, 2, (uint32_t)x[10] | (uint32_t)x[9]);
    set(h, 0, x[8]);
    startup_lock_group_flags(h);
    h->result->value = reg(h, 0, K(802b69c));
    h->result->stop = caller;
    h->result->returned = 1;
}

#endif
