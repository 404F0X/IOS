#ifndef PMAP_BOOTSTRAP_ARM_RUNNING_TIMERS_INC
#define PMAP_BOOTSTRAP_ARM_RUNNING_TIMERS_INC

/* sched_update_pset_load_average, sched_prim.c:8381. The first call
 * precedes membership publication. A runnable set takes a different path. */
static void arm_first_load_average(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8043138), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x90;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 28 - 2 * i;
        U pc = K(8043140) + i * 4;
        save_caller(h, pc, sp + 0x30 + i * 16, first);
        save_caller(h, pc, sp + 0x38 + i * 16, first - 1);
    }
    save_caller(h, K(8043154), sp + 0x80, 29);
    save_caller(h, K(8043154), sp + 0x88, 30);
    set(h, 29, sp + 0x80);
    set(h, 8, read_word(h, K(8043164), K(ab4d000), 8));
    write_word(h, K(8043168), sp + 0x28, 8, x[8]);
    set(h, 8, read_word(h, K(804316c), reg(h, 0, K(804316c)) + 0xb0, 8));
    set(h, 9, read_word(h, K(8043170), x[0] + 0x60, 8));
    set(h, 8, x[8] & x[9]);
    h->state.cpu.q[0] = __builtin_popcountll(x[8]);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    set(h, 23, h->state.cpu.q[0]);
    if (x[23]) {
        h->result->stop = K(804318c);
        return;
    }
    set(h, 8, read_word(h, K(8043400), sp + 0x28, 8));
    set(h, 9, read_word(h, K(804340c), K(ab4d000), 8));
    compare(h, x[9], x[8], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        h->result->stop = K(8043470);
        return;
    }
    restore_caller(h, K(8043418), sp + 0x80, 29);
    restore_caller(h, K(8043418), sp + 0x88, 30);
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = 20 + 2 * i;
        U pc = K(804341c) + i * 4;
        restore_caller(h, pc, sp + 0x70 - i * 16, first);
        restore_caller(h, pc, sp + 0x78 - i * 16, first - 1);
    }
    h->state.cpu.sp += 0x90;
    U next = cpu_action(h, 18, K(8043434), UINT64_C(0xd65f0fff));
    if (next != K(8038900))
        stop(h, 4, next, next, 0);
    h->result->stop = next;
    h->result->returned = 1;
}

/* The three inlined timer_call_setup / running_timer_clear instances
 * share a layout, with different store order and PCs in each instance. */
static void arm_running_callback(Context *h, U pc, U timer, U callback, int tail_first) {
    set(h, 16, callback);
    set(h, 17, 0x73d8);
    sign_callback(h, pc);
    write_word(h, pc + 4, timer + 0x50, 8, h->state.cpu.x[16]);
    write_word(h, pc + 4, timer + 0x58, 8, h->state.cpu.x[20]);
    U pair = timer + (tail_first ? 0x68 : 0x60);
    write_word(h, pc + 8, pair, 8, 0);
    write_word(h, pc + 8, pair + 8, 8, 0);
    write_word(h, pc + 12, timer + (tail_first ? 0x60 : 0x70), 8, 0);
}

static void arm_running_timers(Context *h) {
    U *x = h->state.cpu.x;
    U p = reg(h, 20, K(8038900));
    write_word(h, K(8038900), p + 0x50, 4, 0);
    set(h, 8, UINT64_MAX);
    write_word(h, K(8038908), p + 0x58, 8, x[8]);
    write_word(h, K(803890c), p + 0x70, 8, x[8]);
    write_word(h, K(8038910), p + 0x78, 4, 0);
    write_word(h, K(8038914), p + 0x5b8, 8, p);
    write_word(h, K(8038918), p + 0x5c0, 8, 0);
    set(h, 9, 0x100);
    write_word(h, K(8038920), p + 4, 2, x[9]);
    set(h, 9, p + 0x5c8);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    timer_store_q0(h, K(803892c), x[9]);
    write_word(h, K(8038930), p + 0x600, 2, 0);
    set(h, 9, K(700e000));
    timer_copy_q0(h, K(8038938), x[9] + 0x7d0, p + 0x5f0);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    write_word(h, K(8038944), p + 0x7c, 1, 0);
    timer_store_q0(h, K(8038948), p + 0x80);
    timer_store_q0(h, K(8038948), p + 0x90);
    timer_store_q0(h, K(803894c), p + 0xa0);
    timer_store_q0(h, K(803894c), p + 0xb0);
    timer_store_q0(h, K(8038950), p + 0xc0);
    arm_running_callback(h, K(8038960), p + 0x80, K(80377ac), 0);
    set(h, 9, 0x11);
    write_word(h, K(8038974), p + 0x90, 8, x[9]);
    write_word(h, K(8038978), p + 0x88, 8, 0);
    set(h, 9, read_word(h, K(803897c), p + 0xb0, 8));
    adds(h, x[9], 1);
    if (x[9] != UINT64_MAX)
        write_word(h, K(8038988), p + 0xb0, 8, x[8]);

    set(h, 8, p + 0x80);
    timer_store_q0(h, K(8038990), x[8] + 0x88);
    timer_store_q0(h, K(8038994), p + 0xf8);
    timer_store_q0(h, K(8038998), x[8] + 0xb8);
    timer_store_q0(h, K(803899c), x[8] + 0xa8);
    timer_store_q0(h, K(80389a0), x[8] + 0x98);
    arm_running_callback(h, K(80389b0), p + 0xf8, K(804bc08), 1);
    set(h, 9, 0x11);
    write_word(h, K(80389c4), x[8] + 0x88, 8, x[9]);
    write_word(h, K(80389c8), p + 0x100, 8, 0);
    set(h, 8, read_word(h, K(80389cc), x[8] + 0xa8, 8));
    adds(h, x[8], 1);
    if (x[8] != UINT64_MAX) {
        set(h, 8, UINT64_MAX);
        write_word(h, K(80389dc), p + 0x128, 8, x[8]);
    }

    timer_store_q0(h, K(80389e4), p + 0x1a0);
    timer_store_q0(h, K(80389e4), p + 0x1b0);
    timer_store_q0(h, K(80389e8), p + 0x180);
    timer_store_q0(h, K(80389e8), p + 0x190);
    timer_store_q0(h, K(80389ec), p + 0x170);
    arm_running_callback(h, K(80389fc), p + 0x170, K(8126dd0), 1);
    set(h, 8, 0x11);
    write_word(h, K(8038a10), p + 0x180, 8, x[8]);
    write_word(h, K(8038a14), p + 0x178, 8, 0);
    set(h, 8, read_word(h, K(8038a18), p + 0x1a0, 8));
    adds(h, x[8], 1);
    if (x[8] != UINT64_MAX) {
        set(h, 8, UINT64_MAX);
        write_word(h, K(8038a28), p + 0x1a0, 8, x[8]);
    }
    set(h, 8, read_word(h, K(8038a2c), p + 0x28, 8));
    set(h, 8, read_word(h, K(8038a30), x[8] + 0x3d3c, 4));
    compare(h, x[8], 2, 32);
    set(h, 8, !!(h->state.cpu.nzcv & 4));
    write_word(h, K(8038a3c), p + 0x5b0, 1, x[8]);
    set(h, 8, 0x11);
    write_word(h, K(8038a44), p + 0x5e8, 8, x[8]);
    write_word(h, K(8038a48), p + 0x5e0, 8, 0);
    set(h, 22, cpu_action(h, 8, K(8038a4c), UINT64_C(0xd538d096)));
    h->result->stop = K(8038a50);
}

static void arm_processor_daif(Context *h) {
    set(h, 8, cpu_action(h, 8, K(8038a50), UINT64_C(0xd53b4228)));
    h->result->stop = K(8038a54);
}

#endif
