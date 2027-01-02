#ifndef PMAP_BOOTSTRAP_STARTUP_LOCKS_INC
#define PMAP_BOOTSTRAP_STARTUP_LOCKS_INC

/* Ordinary 21G93 static lock callbacks. The caller supplies the already
 * registered groups; startup_lock_add executes each actual 32-bit LDADD. */
static void startup_lock_finish(Context *h, U pair_pc, U ret_pc, U caller) {
    trace_return(h, pair_pc, ret_pc, caller);
    h->result->value = reg(h, 0, ret_pc);
    h->result->stop = caller;
    h->result->returned = 1;
}

static void startup_compact_table_lock(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(7ffd990));
    trace_leaf_enter(h, K(7ffd990), caller);
    set(h, 9, K(ab3f000));
    set(h, 9, x[9] + 0xd40);
    set(h, 10, read_word(h, K(7ffd9a4), x[9], 4));
    set(h, 9, x[9] + 0xc);
    set(h, 8, UINT32_C(0x22000000));
    U table = reg(h, 0, K(7ffd9ac));
    write_word(h, K(7ffd9ac), table + 0xc0, 4, x[8]);
    write_word(h, K(7ffd9ac), table + 0xc4, 4, x[10]);
    write_word(h, K(7ffd9b0), table + 0xc8, 8, 0);
    set(h, 8, 1);
    startup_lock_add(h, K(7ffd9b8), x[9], 9, x[8]);
    if ((uint32_t)x[10] >> 31)
        stop(h, 4, K(7ffd9c0), K(7ffd9c0), 0);
    startup_lock_finish(h, K(7ffd9dc), K(7ffd9e0), caller);
}

static void startup_mutex(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8730360));
    trace_leaf_enter(h, K(8730360), caller);
    U spec = reg(h, 0, K(873036c));
    set(h, 8, read_word(h, K(873036c), spec, 8));
    set(h, 0, read_word(h, K(873036c), spec + 8, 8));
    set(h, 9, read_word(h, K(8730370), x[0] + 4, 4));
    set(h, 10, UINT32_C(0x22000000));
    write_word(h, K(8730378), x[8], 4, x[10]);
    write_word(h, K(8730378), x[8] + 4, 4, x[9]);
    write_word(h, K(873037c), x[8] + 8, 8, 0);
    set(h, 9, x[0] + 0x10);
    set(h, 8, 1);
    startup_lock_add(h, K(8730388), x[9], 9, x[8]);
    set(h, 9, read_word(h, K(873038c), x[0] + 4, 4));
    if ((uint32_t)x[9] >> 31)
        stop(h, 4, K(8730394), K(8730394), 0);
    startup_lock_finish(h, K(87303a8), K(87303ac), caller);
}

static void startup_rw(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(87303b4));
    trace_leaf_enter(h, K(87303b4), caller);
    set(h, 8, reg(h, 0, K(87303c0)));
    U spec = x[0];
    set(h, 9, read_word(h, K(87303c4), spec, 8));
    set(h, 0, read_word(h, K(87303c4), spec + 8, 8));
    set(h, 10, K(79d1000));
    set(h, 10, x[10] + 0xcc0);
    set(h, 8, read_word(h, K(87303d0), x[8] + 0x10, 8));
    compare(h, x[8], 0, 64);
    if (!x[8])
        set(h, 8, x[10]);
    set(h, 8, read_word(h, K(87303dc), x[8], 4));
    set(h, 8, (uint32_t)x[8] >> 15);
    set(h, 8, (uint32_t)x[8] & 2);
    set(h, 10, 0x42);
    set(h, 8, (uint32_t)x[8] ^ (uint32_t)x[10]);
    set(h, 10, K(700d000));
    h->state.cpu.q[0] = read_word(h, K(87303f4), x[10] + 0xa10, 8);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= UINT64_C(1);
    write_word(h, K(87303f8), x[9], 8, h->state.cpu.q[0]);
    write_word(h, K(87303fc), x[9] + 8, 2, 0);
    write_word(h, K(8730400), x[9] + 0xa, 2, x[8]);
    write_word(h, K(8730404), x[9] + 0xc, 4, 0);
    set(h, 9, x[0] + 0x14);
    set(h, 8, 1);
    startup_lock_add(h, K(8730410), x[9], 9, x[8]);
    set(h, 9, read_word(h, K(8730414), x[0] + 4, 4));
    if ((uint32_t)x[9] >> 31)
        stop(h, 4, K(873041c), K(873041c), 0);
    startup_lock_finish(h, K(8730430), K(8730434), caller);
}

static void startup_spin(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(873043c));
    trace_leaf_enter(h, K(873043c), caller);
    U spec = reg(h, 0, K(8730448));
    set(h, 8, read_word(h, K(8730448), spec, 8));
    set(h, 0, read_word(h, K(8730448), spec + 8, 8));
    set(h, 9, 0x11);
    write_word(h, K(8730450), x[8] + 8, 8, x[9]);
    write_word(h, K(8730454), x[8], 8, 0);
    if (x[0]) {
        set(h, 9, x[0] + 8);
        set(h, 8, 1);
        startup_lock_add(h, K(8730464), x[9], 9, x[8]);
        set(h, 9, read_word(h, K(8730468), x[0] + 4, 4));
        if ((uint32_t)x[9] >> 31)
            stop(h, 4, K(8730470), K(8730470), 0);
    }
    startup_lock_finish(h, K(8730484), K(8730488), caller);
}

static void startup_simple(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(8730494), reg(h, 0, K(8730494)), 8));
    set(h, 9, K(700d000));
    h->state.cpu.q[0] = read_word(h, K(873049c), x[9] + 0x958, 8);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= UINT64_C(1);
    write_word(h, K(87304a0), x[8], 8, h->state.cpu.q[0]);
    set(h, 9, 0x144);
    write_word(h, K(87304a8), x[8] + 8, 8, x[9]);
    h->result->value = reg(h, 0, K(87304ac));
    h->result->stop = reg(h, 30, K(87304ac));
    h->result->returned = 1;
}

static void startup_ticket(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(87304b4), reg(h, 0, K(87304b4)), 8));
    set(h, 9, 0x11);
    write_word(h, K(87304bc), x[8] + 8, 8, x[9]);
    write_word(h, K(87304c0), x[8], 8, 0);
    h->result->value = reg(h, 0, K(87304c4));
    h->result->stop = reg(h, 30, K(87304c4));
    h->result->returned = 1;
}

#endif
