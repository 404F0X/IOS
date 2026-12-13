#ifndef PMAP_BOOTSTRAP_ARM_PROCESSOR_INC
#define PMAP_BOOTSTRAP_ARM_PROCESSOR_INC

/* Typed adaptation of the already used hw_lock_unlock@802FB84 algorithm
 * (pmap_pte_page.c). Keep the real nested PAC frame and live preemption/AST. */
static void arm_processor_unlock(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(802fb84));
    set(h, 30, cpu_action(h, 17, K(802fb84), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(802fb88), sp, 29);
    save_caller(h, K(802fb88), sp + 8, 30);
    set(h, 29, sp);
    write_word(h, K(802fb90), reg(h, 0, K(802fb90)), 8, 0); /* STLR */
    set(h, 8, cpu_action(h, 8, K(802fb94), UINT64_C(0xd538d088)));
    set(h, 9, read_word(h, K(802fb98), x[8] + 0x1a8, 4));
    if (!(uint32_t)x[9]) {
        set(h, 30, K(802fbc4));
        stop(h, 4, K(8736d80), K(8736d80), 0);
    }
    U depth = x[9];
    set(h, 9, (uint32_t)(depth - 1));
    compare(h, depth, 1, 32);
    write_word(h, K(802fba4), x[8] + 0x1a8, 4, x[9]);
    if (h->state.cpu.nzcv & 4) {
        set(h, 8, read_word(h, K(802fbac), x[8] + 0x1a0, 8));
        set(h, 8, read_word(h, K(802fbb0), x[8] + 0x44, 1));
        if (x[8] & 4) {
            restore_caller(h, K(802fbc4), sp, 29);
            restore_caller(h, K(802fbc4), sp + 8, 30);
            h->state.cpu.sp += 0x10;
            set(h, 30, cpu_action(h, 22, K(802fbc8), UINT64_C(0xd50323ff)));
            stop(h, 4, K(815e44c), K(815e44c), 0);
        }
    }
    restore_caller(h, K(802fbb8), sp, 29);
    restore_caller(h, K(802fbb8), sp + 8, 30);
    h->state.cpu.sp += 0x10;
    U next = cpu_action(h, 18, K(802fbbc), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

/* pset_init: normal pset0 path. Scheduler runqueues are initialized later
 * by sched_init, so the boot set skips the nonboot SCHED(pset_init) call. */
static void arm_processor_pset(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8038608));
    set(h, 30, cpu_action(h, 17, K(8038608), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x40;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 24 - i * 2;
        save_caller(h, K(803860c) + i * 4, sp + i * 0x10, first);
        save_caller(h, K(803860c) + i * 4, sp + i * 0x10 + 8, first - 1);
    }
    save_caller(h, K(8038618), sp + 0x30, 29);
    save_caller(h, K(8038618), sp + 0x38, 30);
    set(h, 29, sp + 0x30);
    set(h, 19, reg(h, 1, K(8038620)));
    set(h, 20, reg(h, 0, K(8038624)));
    write_word(h, K(8038628), x[0] + 0x18, 8, 0);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    timer_store_q0(h, K(8038630), x[0] + 0x20);
    timer_store_q0(h, K(8038630), x[0] + 0x30);
    timer_store_q0(h, K(8038634), x[0] + 0x40);
    write_word(h, K(8038638), x[0] + 8, 8, 0);
    write_word(h, K(803863c), x[0] + 4, 4, 0);
    set(h, 8, UINT32_MAX);
    write_word(h, K(8038644), x[0] + 0x10, 4, 0);
    write_word(h, K(8038644), x[0] + 0x14, 4, x[8]);
    const unsigned clear_offsets[] = {0x58, 0xa8, 0x68, 0x78, 0x88, 0x98, 0x3cf0, 0x3d00};
    for (unsigned i = 0; i < sizeof(clear_offsets) / sizeof(clear_offsets[0]); ++i)
        timer_store_q0(h, K(8038648) + i * 4, x[0] + clear_offsets[i]);
    write_word(h, K(8038668), x[0] + 0x3d10, 8, 0);
    set(h, 9, K(700d000));
    h->state.cpu.q[2] = read_word(h, K(8038670), x[9] + 0x958, 8);
    h->state.cpu.q[3] = 0;
    h->state.q_known_mask |= 2;
    write_word(h, K(8038674), x[0] + 0x100, 8, h->state.cpu.q[2]);
    set(h, 9, 0x144);
    write_word(h, K(803867c), x[0] + 0x108, 8, x[9]);
    set(h, 9, 0x3d18);
    timer_store_q0(h, K(8038684), x[0] + x[9]);
    write_word(h, K(8038688), x[0] + 0x3d28, 8, 0);
    set(h, 9, 0x3e44);
    write_word(h, K(8038690), x[0] + x[9], 1, 0);
    set(h, 9, 0x3d48);
    timer_store_q0(h, K(8038698), x[0] + x[9]);
    write_word(h, K(803869c), x[0] + 0x3d58, 8, 0);
    for (unsigned i = 0; i < 8; ++i)
        timer_store_q0(h, K(80386a0) + i * 4, x[0] + 0x3dc0 + i * 0x10);
    set(h, 21, UINT64_MAX);
    write_word(h, K(80386c4), x[0] + 0x3e40, 4, x[8]);
    set(h, 8, K(ab52000));
    set(h, 8, x[8] + 0x400);
    write_word(h, K(80386d0), x[0] + 0x850, 8, x[21]);
    compare(h, x[0], x[8], 64);
    if (!(h->state.cpu.nzcv & 4))
        stop(h, 3, K(80386dc), UINT64_C(0xb97d3a88), 0);
    set(h, 8, K(ab56000));
    set(h, 8, x[8] + 0xa90);
    U id = read_word(h, K(80387a8), reg(h, 20, K(80387a8)), 4);
    set(h, 9, (id & UINT64_C(0x80000000)) ? id | UINT64_C(0xffffffff00000000) : id);
    set(h, 8, x[8] + (x[9] << 3));
    write_word(h, K(80387b0), x[8], 8, x[20]); /* STLR */
    set(h, 1, cpu_action(h, 8, K(80387b4), UINT64_C(0xd538d081)));
    set(h, 8, read_word(h, K(80387b8), x[1] + 0x1a8, 4));
    set(h, 8, (uint32_t)(x[8] + 1));
    write_word(h, K(80387c0), x[1] + 0x1a8, 4, x[8]);
    set(h, 8, K(ab52000));
    set(h, 8, x[8] + 0x2c0);
    set(h, 9, read_word(h, K(80387cc), x[8], 8)); /* LDXR */
    if (x[9])
        stop(h, 3, K(803881c), UINT64_C(0xd503205f), 0);
    U owner = read_word(h, K(80387d4), x[8], 8); /* CASA */
    if (!owner)
        write_word(h, K(80387d4), x[8], 8, x[1]);
    set(h, 9, owner);
    compare(h, x[9], 0, 64);
    if (x[9]) {
        set(h, 0, K(ab52000));
        set(h, 0, x[0] + 0x2c0);
        set(h, 2, K(79d1000));
        set(h, 2, x[2] + 0xd10);
        set(h, 30, K(8038834));
        stop(h, 4, K(802f9cc), K(802f9cc), 0);
    }
    set(h, 8, read_word(h, K(80387e0), x[20], 4));
    set(h, 9, 1);
    set(h, 8, x[9] << (x[8] & 63));
    set(h, 9, read_word(h, K(80387ec), x[19] + 0x28, 8));
    set(h, 8, x[8] | x[9]);
    write_word(h, K(80387f4), x[19] + 0x28, 8, x[8]);
    write_word(h, K(80387f8), x[20] + 0x3d30, 8, x[19]);
    set(h, 0, K(ab52000));
    set(h, 0, x[0] + 0x2c0);
    restore_caller(h, K(8038804), sp + 0x30, 29);
    restore_caller(h, K(8038804), sp + 0x38, 30);
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 20 + i * 2;
        U offset = 0x20 - i * 0x10;
        restore_caller(h, K(8038808) + i * 4, sp + offset, first);
        restore_caller(h, K(8038808) + i * 4, sp + offset + 8, first - 1);
    }
    h->state.cpu.sp += 0x40;
    set(h, 30, cpu_action(h, 22, K(8038814), UINT64_C(0xd50323ff)));
    if (reg(h, 30, K(8038818)) != caller)
        stop(h, 4, x[30], x[30], 0);
    arm_processor_unlock(h);
}

/* processor_init's boot-processor prefix. The first unimplemented callee
 * is sched_update_pset_load_average@8043138; preserve its actual call ABI. */
static void arm_processor_init(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8038838), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x40;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 24 - i * 2;
        save_caller(h, K(803883c) + i * 4, sp + i * 0x10, first);
        save_caller(h, K(803883c) + i * 4, sp + i * 0x10 + 8, first - 1);
    }
    save_caller(h, K(8038848), sp + 0x30, 29);
    save_caller(h, K(8038848), sp + 0x38, 30);
    set(h, 29, sp + 0x30);
    set(h, 21, reg(h, 2, K(8038850)));
    set(h, 19, reg(h, 1, K(8038854)));
    set(h, 20, reg(h, 0, K(8038858)));
    write_word(h, K(803885c), x[0] + 0x54, 4, x[1]);
    set(h, 9, K(ab4c000));
    set(h, 9, x[9] + 0x28);
    set(h, 8, x[1]);
    compare(h, x[0], x[9], 64);
    if (!(h->state.cpu.nzcv & 4)) {
        set(h, 0, x[20] + 0x1e8);
        set(h, 30, K(803887c));
        stop(h, 4, K(804a368), K(804a368), 0);
    }
    write_word(h, K(8038888), x[20], 4, 0);
    h->state.cpu.q[0] = h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= 1;
    timer_store_q0(h, K(8038890), x[20] + 0x10);
    write_word(h, K(8038894), x[20] + 0x20, 8, 0);
    write_word(h, K(8038894), x[20] + 0x28, 8, x[21]);
    write_word(h, K(8038898), x[20] + 0x48, 8, 0);
    set(h, 9, K(700e000));
    load_vector(h, K(80388a0), x[9] + 0x7c0, 0);
    timer_store_q0(h, K(80388a4), x[20] + 0x30);
    write_word(h, K(80388a8), x[20] + 0x40, 4, 0);
    write_word(h, K(80388ac), x[20] + 6, 2, 0);
    write_word(h, K(80388b0), x[20] + 8, 1, 0);
    U cpu_id = (uint32_t)x[8];
    if (cpu_id & UINT64_C(0x80000000))
        cpu_id |= UINT64_C(0xffffffff00000000);
    set(h, 8, x[21] + (cpu_id << 2));
    set(h, 9, 6);
    write_word(h, K(80388bc), x[8] + 0x3d60, 4, x[9]);
    set(h, 8, read_word(h, K(80388c0), x[20] + 0x54, 4));
    set(h, 9, 1);
    set(h, 8, x[9] << (x[8] & 63));
    set(h, 10, read_word(h, K(80388cc), x[20] + 0x28, 8));
    set(h, 11, read_word(h, K(80388d0), x[10] + 0x3d50, 8));
    set(h, 8, x[11] & ~x[8]);
    write_word(h, K(80388d8), x[10] + 0x3d50, 8, x[8]);
    set(h, 8, read_word(h, K(80388dc), x[20] + 0x54, 4));
    set(h, 8, x[9] << (x[8] & 63));
    set(h, 9, read_word(h, K(80388e4), x[20] + 0x28, 8));
    set(h, 10, read_word(h, K(80388e8), x[9] + 0x3d58, 8));
    set(h, 8, x[10] & ~x[8]);
    write_word(h, K(80388f0), x[9] + 0x3d58, 8, x[8]);
    set(h, 0, read_word(h, K(80388f4), x[20] + 0x28, 8));
    set(h, 1, 0);
    set(h, 30, K(8038900));
    h->result->stop = K(8043138);
    return;
}

static void arm_processor_bootstrap(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(8038514));
    set(h, 30, cpu_action(h, 17, K(8038514), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(8038518), sp, 20);
    save_caller(h, K(8038518), sp + 8, 19);
    save_caller(h, K(803851c), sp + 0x10, 29);
    save_caller(h, K(803851c), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 1, K(ab81000));
    set(h, 1, x[1] + 0xcf0);
    set(h, 19, K(ab52000));
    set(h, 19, x[19] + 0x400);
    write_word(h, K(8038534), x[1], 8, x[19]);
    write_word(h, K(8038538), x[1] + 0x20, 4, 0);
    set(h, 8, K(7a65000));
    set(h, 8, read_word(h, K(8038540), x[8] + 0x268, 8));
    set(h, 9, read_word(h, K(8038544), x[8], 4));
    write_word(h, K(8038548), x[19], 4, x[9]);
    set(h, 9, read_word(h, K(803854c), x[8], 4));
    write_word(h, K(8038550), x[19] + 0x3d38, 4, x[9]);
    set(h, 8, read_word(h, K(8038554), x[8] + 4, 4));
    compare(h, x[8], 1, 32);
    set(h, 8, 1);
    set(h, 9, K(ab52000));
    set(h, 9, x[9] + 0x1e0);
    set(h, 10, K(ab52000));
    set(h, 10, x[10] + 0x1e8);
    int efficiency = !!(h->state.cpu.nzcv & 4);
    set(h, 11, (uint32_t)(x[8] + !efficiency));
    set(h, 12, efficiency ? x[10] : x[9]);
    set(h, 8, (uint32_t)(x[8] + efficiency));
    set(h, 9, efficiency ? x[9] : x[10]);
    write_word(h, K(8038580), x[19] + 0x3d3c, 4, x[11]);
    write_word(h, K(8038584), x[1] + 0x20, 4, x[11]);
    write_word(h, K(8038588), x[12], 8, x[1]);
    set(h, 10, K(ab81000));
    set(h, 10, x[10] + 0xd40);
    write_word(h, K(8038594), x[10] + 0x20, 4, x[8]);
    write_word(h, K(8038598), x[9], 8, x[10]);
    write_word(h, K(803859c), x[1] + 0x10, 8, x[10]);
    set(h, 0, x[19]);
    set(h, 30, K(80385a8));
    arm_processor_pset(h);
    const U queues[] = {K(ab815c0), K(ab569b0), K(ab82100), K(ab56a68), K(ab56b30)};
    set(h, 8, K(ab81000));
    set(h, 8, queues[0]);
    write_word(h, K(80385b0), x[8], 8, x[8]);
    write_word(h, K(80385b0), x[8] + 8, 8, x[8]);
    set(h, 8, K(ab56000));
    set(h, 8, queues[1]);
    set(h, 9, K(ab82000));
    set(h, 9, queues[2]);
    write_word(h, K(80385c4), x[8], 8, x[8]);
    write_word(h, K(80385c4), x[8] + 8, 8, x[8]);
    write_word(h, K(80385c8), x[9], 8, x[9]);
    write_word(h, K(80385c8), x[9] + 8, 8, x[9]);
    set(h, 8, K(ab56000));
    set(h, 8, queues[3]);
    write_word(h, K(80385d4), x[8], 8, x[8]);
    write_word(h, K(80385d4), x[8] + 8, 8, x[8]);
    set(h, 8, K(ab56000));
    set(h, 8, queues[4]);
    set(h, 0, K(ab4c000));
    set(h, 0, x[0] + 0x28);
    write_word(h, K(80385e8), x[8], 8, x[8]);
    write_word(h, K(80385e8), x[8] + 8, 8, x[8]);
    set(h, 8, K(7a78000));
    set(h, 1, read_word(h, K(80385f0), x[8] + 0xdb8, 4));
    set(h, 2, reg(h, 19, K(80385f4)));
    restore_caller(h, K(80385f8), sp + 0x10, 29);
    restore_caller(h, K(80385f8), sp + 0x18, 30);
    restore_caller(h, K(80385fc), sp, 20);
    restore_caller(h, K(80385fc), sp + 8, 19);
    h->state.cpu.sp += 0x20;
    set(h, 30, cpu_action(h, 22, K(8038600), UINT64_C(0xd50323ff)));
    if (reg(h, 30, K(8038604)) != caller)
        stop(h, 4, x[30], x[30], 0);
    arm_processor_init(h);
}

#endif
