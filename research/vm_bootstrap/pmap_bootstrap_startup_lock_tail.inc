#ifndef PMAP_BOOTSTRAP_STARTUP_LOCK_TAIL_INC
#define PMAP_BOOTSTRAP_STARTUP_LOCK_TAIL_INC

static void startup_lock_tail_return(Context *h, U pc, U caller) {
    U next = cpu_action(h, 18, pc, UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, pc);
    h->result->stop = next;
    h->result->returned = 1;
}

/* workload_config_setup: one production mutex in this RELEASE KC. Group
 * attributes/counters are the live output of the preceding group callbacks. */
static void startup_lock_single(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(873169c));
    set(h, 30, cpu_action(h, 17, K(873169c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(87316a0), sp, 29);
    save_caller(h, K(87316a0), sp + 8, 30);
    set(h, 29, sp);
    set(h, 9, K(ab40790));
    set(h, 10, read_word(h, K(87316b0), x[9], 4));
    set(h, 9, x[9] + 0xc);
    set(h, 8, K(ab9a748));
    set(h, 11, UINT32_C(0x22000000));
    write_word(h, K(87316c0), x[8], 4, x[11]);
    write_word(h, K(87316c0), x[8] + 4, 4, x[10]);
    write_word(h, K(87316c4), x[8] + 8, 8, 0);
    set(h, 8, 1);
    startup_lock_add(h, K(87316cc), x[9], 9, x[8]);
    if ((uint32_t)x[10] >> 31) {
        set(h, 9, K(ab4078c));
        startup_lock_add(h, K(87316dc), x[9], 8, x[8]);
        set(h, 9, UINT32_C(0xf0000001));
        set(h, 8, (uint32_t)(x[8] + x[9]));
        compare(h, x[8], x[9], 32);
        if (!(h->state.cpu.nzcv & 2) || (h->state.cpu.nzcv & 4)) {
            set(h, 0, K(ab4078c));
            set(h, 30, K(8731704));
            h->result->stop = K(8738138);
            return;
        }
    }
    restore_caller(h, K(87316f0), sp, 29);
    restore_caller(h, K(87316f0), sp + 8, 30);
    h->state.cpu.sp += 0x10;
    startup_lock_tail_return(h, K(87316f4), caller);
}

/* ht_startup_init: actual 32-byte epoch-sync bucket layout and repeated
 * live descriptor/group reads, including the hardware LDADD hook. */
static void startup_lock_arrays(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(87334ac));
    set(h, 30, cpu_action(h, 17, K(87334ac), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(87334b0), sp, 29);
    save_caller(h, K(87334b0), sp + 8, 30);
    set(h, 29, sp);
    set(h, 8, read_word(h, K(87334b8), reg(h, 0, K(87334b8)), 4));
    if (x[8]) {
        set(h, 8, 0);
        set(h, 9, 0);
        set(h, 10, 0x11);
        set(h, 11, K(ab40948));
        set(h, 12, 1);
        set(h, 13, UINT32_C(0xf0000001));
        set(h, 14, K(ab40944));
        for (;;) {
            set(h, 15, read_word(h, K(87334e4), x[0] + 8, 8));
            set(h, 16, x[15] + x[8]);
            write_word(h, K(87334ec), x[15] + x[8], 8, x[16]);
            set(h, 15, read_word(h, K(87334f0), x[0] + 8, 8));
            set(h, 15, x[15] + x[8]);
            write_word(h, K(87334f8), x[15] + 8, 8, x[15]);
            set(h, 15, read_word(h, K(87334fc), x[0] + 8, 8));
            set(h, 15, x[15] + x[8]);
            write_word(h, K(8733504), x[15] + 0x18, 8, x[10]);
            write_word(h, K(8733508), x[15] + 0x10, 8, 0);
            set(h, 15, x[11] + 4);
            startup_lock_add(h, K(8733510), x[15], 15, x[12]);
            set(h, 15, read_word(h, K(8733514), x[11], 4));
            if ((uint32_t)x[15] >> 31) {
                startup_lock_add(h, K(873351c), x[14], 15, x[12]);
                set(h, 15, (uint32_t)(x[15] + x[13]));
                compare(h, x[15], x[13], 32);
                if (!(h->state.cpu.nzcv & 2) || (h->state.cpu.nzcv & 4)) {
                    set(h, 0, K(ab40944));
                    set(h, 30, K(8733554));
                    h->result->stop = K(8738138);
                    return;
                }
            }
            set(h, 9, x[9] + 1);
            set(h, 15, read_word(h, K(8733530), x[0], 4));
            set(h, 8, x[8] + 0x20);
            compare(h, x[9], x[15], 64);
            if (h->state.cpu.nzcv & 2)
                break;
        }
    }
    restore_caller(h, K(8733540), sp, 29);
    restore_caller(h, K(8733540), sp + 8, 30);
    h->state.cpu.sp += 0x10;
    startup_lock_tail_return(h, K(8733544), caller);
}

/* smr_cpu_init: master processor has no thread creation call. The worker
 * pointer uses the real linker-relative per-CPU displacement. */
static void startup_lock_master(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(805098c));
    set(h, 30, cpu_action(h, 17, K(805098c), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x90;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8050994), sp + 0x60, 22);
    save_caller(h, K(8050994), sp + 0x68, 21);
    save_caller(h, K(8050998), sp + 0x70, 20);
    save_caller(h, K(8050998), sp + 0x78, 19);
    save_caller(h, K(805099c), sp + 0x80, 29);
    save_caller(h, K(805099c), sp + 0x88, 30);
    set(h, 29, sp + 0x80);
    set(h, 8, K(ab4d000));
    set(h, 8, read_word(h, K(80509ac), x[8], 8));
    set(h, 9, K(ab4c028));
    set(h, 10, K(ab48100));
    write_word(h, K(80509c0), x[29] - 0x28, 8, x[8]);
    set(h, 8, x[10] - x[9]);
    set(h, 21, reg(h, 0, K(80509c8)) + x[8]);
    write_word(h, K(80509cc), x[21] + 8, 8, x[0]);
    set(h, 8, 9);
    set(h, 19, x[21]);
    write_word(h, K(80509d8), x[19] + 0x10, 4, x[8]);
    set(h, 19, x[19] + 0x10);
    write_word(h, K(80509dc), x[21] + 0x18, 8, 0);
    write_word(h, K(80509dc), x[21] + 0x20, 8, 0);
    set(h, 8, 0x144);
    write_word(h, K(80509e4), x[21] + 0x14, 4, x[8]);
    set(h, 8, 1);
    write_word(h, K(80509ec), x[21] + 0x28, 1, x[8]);
    write_word(h, K(80509f0), x[21] + 0x38, 8, 0);
    set(h, 20, x[21] + 0x48);
    write_word(h, K(80509f8), x[21] + 0x50, 8, x[20]);
    write_word(h, K(80509f8), x[21] + 0x58, 8, x[20]);
    write_word(h, K(80509fc), x[21] + 0x60, 8, x[20]);
    set(h, 8, x[21]);
    write_word(h, K(8050a04), x[8] + 0x70, 8, 0);
    set(h, 8, x[8] + 0x70);
    write_word(h, K(8050a08), x[21] + 0x78, 8, x[8]);
    compare(h, x[0], x[9], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        h->result->stop = K(8050a14);
        return;
    }
    set(h, 8, read_word(h, K(8050a98), reg(h, 29, K(8050a98)) - 0x28, 8));
    set(h, 9, K(ab4d000));
    set(h, 9, read_word(h, K(8050aa4), x[9], 8));
    compare(h, x[9], x[8], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        h->result->stop = K(8050ac4);
        return;
    }
    restore_caller(h, K(8050ab0), sp + 0x80, 29);
    restore_caller(h, K(8050ab0), sp + 0x88, 30);
    restore_caller(h, K(8050ab4), sp + 0x70, 20);
    restore_caller(h, K(8050ab4), sp + 0x78, 19);
    restore_caller(h, K(8050ab8), sp + 0x60, 22);
    restore_caller(h, K(8050ab8), sp + 0x68, 21);
    h->state.cpu.sp += 0x90;
    startup_lock_tail_return(h, K(8050ac0), caller);
}

#endif
