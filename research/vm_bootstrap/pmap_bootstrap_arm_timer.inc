#ifndef PMAP_BOOTSTRAP_ARM_TIMER_INC
#define PMAP_BOOTSTRAP_ARM_TIMER_INC

/* timer_call_init: XNU kern/timer_call.c:222-267,1557-1599. The target
 * divides by seconds first, keeping the intermediate product in 64 bits. */
static U timer_ticks(U ns, U hz) {
    const U billion = UINT64_C(1000000000);
    return (ns / billion) * hz + (ns % billion) * hz / billion;
}

static void timer_store_q0(Context *h, U pc, U address) {
    write_word(h, pc, address, 8, h->state.cpu.q[0]);
    write_word(h, pc, address + 8, 8, h->state.cpu.q[1]);
}

static void timer_copy_q0(Context *h, U pc, U src, U dst) {
    load_vector(h, pc, src, 0);
    timer_store_q0(h, pc + 4, dst);
}

/* Only the policy intervals are converted. Priority shifts, QoS scale
 * and rate-limit fields are copied in the load/store order of the KC. */
static void timer_coalescing(Context *h) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    U src = K(ab2f9b8), dst = K(ab9a66c);
    U hz = read_word(h, K(807ac40), reg(h, 8, K(807ac40)), 4);
    set(h, 11, hz);
    set(h, 9, ((hz >> 5) * UINT64_C(0xa7c5ac5)) >> 39);
    write_word(h, K(807ac5c), K(ab56ac8), 8, x[9]);
    set(h, 9, src);
    U idle = read_word(h, K(807ac68), src, 4);
    U interrupt = read_word(h, K(807ac68), src + 4, 4);
    set(h, 10, dst);
    write_word(h, K(807ac9c), dst, 4, timer_ticks(idle, hz));
    write_word(h, K(807ac9c), dst + 4, 4, timer_ticks(interrupt, hz));
    U resort = read_word(h, K(807aca0), src + 8, 4);
    write_word(h, K(807acb8), dst + 8, 4, timer_ticks(resort, hz));
    U shift = read_word(h, K(807acbc), src + 0x1c, 4);
    write_word(h, K(807acc0), dst + 0x1c, 4, shift);

    U rt = read_word(h, K(807acc4), src + 0x20, 8);
    U bg = read_word(h, K(807acc4), src + 0x28, 8);
    write_word(h, K(807acdc), dst + 0x24, 8, timer_ticks(rt, hz));
    write_word(h, K(807acf4), dst + 0x2c, 8, timer_ticks(bg, hz));
    U kernel = read_word(h, K(807acf8), src + 0x30, 8);
    U fixed = read_word(h, K(807acf8), src + 0x38, 8);
    set(h, 14, kernel / x[19]);
    timer_copy_q0(h, K(807ad10), src + 0xc, dst + 0xc);
    write_word(h, K(807ad18), dst + 0x34, 8, timer_ticks(kernel, hz));
    write_word(h, K(807ad30), dst + 0x3c, 8, timer_ticks(fixed, hz));
    U timeshare = read_word(h, K(807ad34), src + 0x40, 8);
    write_word(h, K(807ad4c), dst + 0x44, 8, timer_ticks(timeshare, hz));

    U tier0 = read_word(h, K(807ad50), src + 0x60, 8);
    U tier1 = read_word(h, K(807ad50), src + 0x68, 8);
    hz = read_word(h, K(807ad58), x[8], 4);
    set(h, 8, hz);
    write_word(h, K(807ad6c), dst + 0x64, 8, timer_ticks(tier0, hz));
    write_word(h, K(807ad84), dst + 0x6c, 8, timer_ticks(tier1, hz));
    U tier2 = read_word(h, K(807ad88), src + 0x70, 8);
    U tier3 = read_word(h, K(807ad88), src + 0x78, 8);
    write_word(h, K(807ada0), dst + 0x74, 8, timer_ticks(tier2, hz));
    timer_copy_q0(h, K(807ada4), src + 0x48, dst + 0x4c);
    write_word(h, K(807adc0), dst + 0x7c, 8, timer_ticks(tier3, hz));
    timer_copy_q0(h, K(807adc4), src + 0x90, dst + 0x94);
    U tier4 = read_word(h, K(807adcc), src + 0x80, 8);
    U tier5 = read_word(h, K(807adcc), src + 0x88, 8);
    set(h, 13, tier4 / x[19]);
    write_word(h, K(807ade4), dst + 0x84, 8, timer_ticks(tier4, hz));
    q[0] = read_word(h, K(807ade8), src + 0x58, 8);
    q[1] = 0;
    write_word(h, K(807adec), dst + 0x5c, 8, q[0]);
    set(h, 11, tier5 / x[19]);
    set(h, 12, (tier5 + x[11] * x[20]) * hz / x[19]);
    set(h, 11, x[11] * hz + x[12]);
    write_word(h, K(807ae04), dst + 0x8c, 8, x[11]);
    q[0] = read_word(h, K(807ae08), src + 0xa0, 8);
    q[1] = 0;
    write_word(h, K(807ae0c), dst + 0xa4, 8, q[0]);

    U limit_us = read_word(h, K(807ae14), K(ab2df90), 8);
    set(h, 10, 1000);
    set(h, 9, timer_ticks(limit_us * x[10], hz));
    set(h, 11, K(abe2000));
    write_word(h, K(807ae38), x[11] + 0x320, 8, x[9]);
    U interval_us = read_word(h, K(807ae40), K(ab2df98), 8);
    set(h, 9, interval_us * x[10]);
    set(h, 10, x[9] / x[19]);
    set(h, 8, timer_ticks(x[9], hz));
    set(h, 9, K(abe2000));
    write_word(h, K(807ae60), x[9] + 0x328, 8, x[8]);
}

static void timer_longterm_queue(Context *h) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    U base = K(ab2dfb0);
    set(h, 9, base);
    q[0] = q[1] = UINT64_MAX;
    h->state.q_known_mask |= 1;
    timer_store_q0(h, K(807abd8), base + 0x68);
    write_word(h, K(807abdc), base, 8, base);
    write_word(h, K(807abdc), base + 8, 8, base);
    q[0] = read_word(h, K(807abe4), K(700d958), 8);
    q[1] = 0;
    write_word(h, K(807abe8), base + 0x28, 8, q[0]);
    set(h, 10, 0x144);
    write_word(h, K(807abf0), base + 0x30, 8, x[10]);
    write_word(h, K(807abf4), base + 0x10, 8, 0);
    q[0] = q[1] = 0;
    const unsigned offsets[] = {0x98, 0x88, 0xa8, 0xb8, 0xc8};
    for (unsigned i = 0; i < 5; ++i)
        timer_store_q0(h, K(807abfc) + i * 4, base + offsets[i]);
    set(h, 16, K(807ae88));
    set(h, 17, 0x73d8);
    sign_callback(h, K(807ac1c));
    write_word(h, K(807ac20), base + 0xd8, 8, x[16]);
    write_word(h, K(807ac20), base + 0xe0, 8, base);
    write_word(h, K(807ac24), base + 0xf0, 8, 0);
    write_word(h, K(807ac24), base + 0xf8, 8, 0);
    write_word(h, K(807ac28), base + 0xe8, 8, 0);
    set(h, 10, 0x11);
    write_word(h, K(807ac30), base + 0x98, 8, x[10]);
    write_word(h, K(807ac34), base + 0x90, 8, 0);
    set(h, 10, K(abe2000));
    write_word(h, K(807ac3c), x[10] + 0x310, 8, base);
}

static void arm_timer_call_init(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(807ab04));
    set(h, 30, cpu_action(h, 17, K(807ab04), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x40;
    U sp = h->state.cpu.sp;
    save_caller(h, K(807ab0c), sp + 0x10, 22);
    save_caller(h, K(807ab0c), sp + 0x18, 21);
    save_caller(h, K(807ab10), sp + 0x20, 20);
    save_caller(h, K(807ab10), sp + 0x28, 19);
    save_caller(h, K(807ab14), sp + 0x30, 29);
    save_caller(h, K(807ab14), sp + 0x38, 30);
    set(h, 29, sp + 0x30);
    set(h, 20, 0 - UINT64_C(1000000000));
    set(h, 19, 1000000000);
    write_word(h, K(807ab2c), sp + 0xc, 4, 0);
    set(h, 8, UINT64_MAX);
    set(h, 21, K(ab2e000));
    write_word(h, K(807ab38), x[21] + 8, 8, x[8]);
    set(h, 8, read_word(h, K(807ab40), K(7ad5568), 8));
    set(h, 0, x[8] + 0x6c);
    set(h, 1, K(708ab5e));
    set(h, 2, sp + 0xc);
    set(h, 3, 4);
    set(h, 4, 0);
    set(h, 30, K(807ab60));
    tunable_parser(h);
    set(h, 8, K(ab28000));
    if ((uint32_t)reg(h, 0, K(807ab68))) {
        set(h, 10, read_word(h, K(807ab6c), sp + 0xc, 4));
        compare(h, x[10], 0, 32);
        set(h, 9, x[10] ? x[10] * 1000000 : UINT64_MAX);
        write_word(h, K(807ab84), x[21] + 8, 8, x[9]);
    } else {
        set(h, 9, read_word(h, K(807ae78), reg(h, 21, K(807ae78)) + 8, 8));
        (void)adds(h, x[9], 1);
    }
    if (x[9] != UINT64_MAX) {
        set(h, 10, x[9] / x[19]);
        set(h, 11, read_word(h, K(807ab90), x[8], 4));
        set(h, 9, timer_ticks(x[9], x[11]));
        set(h, 10, K(ab2e008));
        set(h, 11, startup_umulh(x[9], UINT64_C(0xcccccccccccccccd)) >> 3);
        write_word(h, K(807abbc), x[10], 8, x[9]);
        write_word(h, K(807abbc), x[10] + 8, 8, x[11]);
        timer_copy_q0(h, K(807abc4), K(700e770), x[10] + 0xc0);
    }
    timer_longterm_queue(h);
    timer_coalescing(h);
    restore_caller(h, K(807ae64), sp + 0x30, 29);
    restore_caller(h, K(807ae64), sp + 0x38, 30);
    restore_caller(h, K(807ae68), sp + 0x20, 20);
    restore_caller(h, K(807ae68), sp + 0x28, 19);
    restore_caller(h, K(807ae6c), sp + 0x10, 22);
    restore_caller(h, K(807ae6c), sp + 0x18, 21);
    h->state.cpu.sp += 0x40;
    U next = cpu_action(h, 18, K(807ae74), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
    h->result->stop = next;
    h->result->returned = 1;
}
#endif
