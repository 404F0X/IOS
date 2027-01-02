#ifndef PMAP_BOOTSTRAP_ARM_PROCESSOR_PUBLISH_INC
#define PMAP_BOOTSTRAP_ARM_PROCESSOR_PUBLISH_INC

/* lck_ticket_unlock@802F5D0: release the actual ticket byte before the
 * matching enable_preemption. The enclosing processor_init frame is live. */
static void arm_processor_publish_ticket_unlock(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(802f5d0));
    set(h, 30, cpu_action(h, 17, K(802f5d0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x10;
    U sp = h->state.cpu.sp;
    save_caller(h, K(802f5d4), sp, 29);
    save_caller(h, K(802f5d4), sp + 8, 30);
    set(h, 29, sp);
    write_word(h, K(802f5dc), reg(h, 0, K(802f5dc)) + 0xc, 4, 0);
    set(h, 8, read_word(h, K(802f5e0), x[0] + 0xa, 1));
    set(h, 8, (uint32_t)(x[8] + 1));
    write_word(h, K(802f5e8), x[0] + 0xa, 1, x[8]); /* STLURB */
    set(h, 8, cpu_action(h, 8, K(802f5ec), UINT64_C(0xd538d088)));
    set(h, 9, read_word(h, K(802f5f0), x[8] + 0x1a8, 4));
    if (!x[9]) {
        set(h, 30, K(802f61c));
        stop(h, 4, K(8736d80), K(8736d80), 0);
    }
    U depth = x[9];
    set(h, 9, (uint32_t)(depth - 1));
    compare(h, depth, 1, 32);
    write_word(h, K(802f5fc), x[8] + 0x1a8, 4, x[9]);
    if (h->state.cpu.nzcv & 4) {
        set(h, 8, read_word(h, K(802f604), x[8] + 0x1a0, 8));
        set(h, 8, read_word(h, K(802f608), x[8] + 0x44, 1));
        if (x[8] & 4) {
            restore_caller(h, K(802f61c), sp, 29);
            restore_caller(h, K(802f61c), sp + 8, 30);
            h->state.cpu.sp += 0x10;
            set(h, 30, cpu_action(h, 22, K(802f620), UINT64_C(0xd50323ff)));
            stop(h, 4, K(815e44c), K(815e44c), 0);
        }
    }
    restore_caller(h, K(802f610), sp, 29);
    restore_caller(h, K(802f610), sp + 8, 30);
    h->state.cpu.sp += 0x10;
    U next = cpu_action(h, 18, K(802f614), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

/* ml_set_interrupts_enabled@815AB30, normal splx(saved=false). DAIF is
 * consumed from the real software CPU bank. Alternate interrupt-changing
 * branches stop at their first unimplemented target instruction. */
static void arm_processor_publish_interrupts(Context *h) {
    U *x = h->state.cpu.x;
    U caller = reg(h, 30, K(815ab30));
    set(h, 30, cpu_action(h, 17, K(815ab30), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x20;
    U sp = h->state.cpu.sp;
    save_caller(h, K(815ab34), sp, 20);
    save_caller(h, K(815ab34), sp + 8, 19);
    save_caller(h, K(815ab38), sp + 0x10, 29);
    save_caller(h, K(815ab38), sp + 0x18, 30);
    set(h, 29, sp + 0x10);
    set(h, 19, cpu_action(h, 8, K(815ab40), UINT64_C(0xd53b4233)));
    set(h, 8, x[19] & 0x80);
    if ((uint32_t)reg(h, 0, K(815ab48)))
        stop(h, 4, K(815ab4c), K(815ab4c), 0);
    if (!x[8])
        stop(h, 4, K(815ab80), UINT64_C(0xd50347df), 0);
    set(h, 8, 1);
    set(h, 0, (uint32_t)x[8] & ~((uint32_t)x[19] >> 7));
    restore_caller(h, K(815ab8c), sp + 0x10, 29);
    restore_caller(h, K(815ab8c), sp + 0x18, 30);
    restore_caller(h, K(815ab90), sp, 20);
    restore_caller(h, K(815ab90), sp + 8, 19);
    h->state.cpu.sp += 0x20;
    U next = cpu_action(h, 18, K(815ab94), UINT64_C(0xd65f0fff));
    if (next != caller)
        stop(h, 4, next, next, 0);
}

/* Resume processor_init@8038A54 in its original signed frame. The caller
 * supplied X8 is the preceding MRS DAIF result, not a new constant. Single
 * boot CPU atomic accesses use the same ordered read/write ABI as the
 * existing pset initializer and startup_lock_add. */
static void arm_processor_publish(Context *h) {
    U *x = h->state.cpu.x;
    if (!(reg(h, 8, K(8038a54)) & 0x80)) {
        h->result->stop = K(8038a58);
        return;
    }
    set(h, 9, 1);
    set(h, 23, (uint32_t)x[9] & ~((uint32_t)x[8] >> 7));
    set(h, 24, reg(h, 21, K(8038a64)) + 0x100);
    set(h, 8, read_word(h, K(8038a68), reg(h, 22, K(8038a68)) + 0x1a8, 4));
    set(h, 8, (uint32_t)(x[8] + 1));
    write_word(h, K(8038a70), x[22] + 0x1a8, 4, x[8]);
    set(h, 8, x[21] + 0x108);
    set(h, 9, UINT32_C(0x01000000));
    startup_lock_add(h, K(8038a7c), x[8], 8, x[9]); /* LDADDA */
    set(h, 9, (uint32_t)x[8] >> 16 & 0xff);
    compare(h, x[9], (uint32_t)x[8] >> 24, 32);
    if (!(h->state.cpu.nzcv & 4)) {
        h->result->stop = K(8038b90);
        return;
    }
    set(h, 8, read_word(h, K(8038a8c), x[22] + 0x4a0, 4));
    write_word(h, K(8038a90), x[21] + 0x10c, 4, x[8]);
    set(h, 8, 1);
    set(h, 8, x[8] << (reg(h, 19, K(8038a98)) & 63));
    h->state.cpu.q[0] = h->state.cpu.q[1] = x[8];
    h->state.q_known_mask |= 1;
    load_vector(h, K(8038aa0), x[21] + 0x58, 1);
    h->state.cpu.q[0] |= h->state.cpu.q[2];
    h->state.cpu.q[1] |= h->state.cpu.q[3];
    timer_store_q0(h, K(8038aa8), x[21] + 0x58);
    set(h, 9, read_word(h, K(8038aac), x[21] + 0xa0, 8));
    set(h, 9, x[9] | x[8]);
    write_word(h, K(8038ab4), x[21] + 0xa0, 8, x[9]);
    set(h, 9, read_word(h, K(8038ab8), x[21] + 0x68, 8));
    set(h, 8, x[9] | x[8]);
    write_word(h, K(8038ac0), x[21] + 0x68, 8, x[8]);
    set(h, 8, read_word(h, K(8038ac4), x[21] + 0x10, 4));
    set(h, 9, (uint32_t)(x[8] + 1));
    write_word(h, K(8038acc), x[21] + 0x10, 4, x[9]);
    if (x[8]) {
        set(h, 8, read_word(h, K(8038ad4), x[21] + 8, 4));
        set(h, 9, read_word(h, K(8038ad4), x[21] + 0xc, 4));
        compare(h, x[8], x[19], 32);
        int lt = ((h->state.cpu.nzcv >> 3) & 1) != (h->state.cpu.nzcv & 1);
        set(h, 8, lt ? (uint32_t)x[8] : (uint32_t)x[19]);
        compare(h, x[9], x[19], 32);
        int gt = !(h->state.cpu.nzcv & 4) &&
                 (((h->state.cpu.nzcv >> 3) & 1) == (h->state.cpu.nzcv & 1));
        set(h, 9, gt ? (uint32_t)x[9] : (uint32_t)x[19]);
        write_word(h, K(8038ae8), x[21] + 8, 4, x[8]);
        write_word(h, K(8038ae8), x[21] + 0xc, 4, x[9]);
    } else {
        write_word(h, K(8038af0), x[21] + 8, 4, x[19]);
        write_word(h, K(8038af0), x[21] + 0xc, 4, x[19]);
    }
    set(h, 0, x[24]);
    set(h, 30, K(8038afc));
    arm_processor_publish_ticket_unlock(h);
    set(h, 0, reg(h, 23, K(8038afc)));
    set(h, 30, K(8038b04));
    arm_processor_publish_interrupts(h);
    set(h, 8, read_word(h, K(8038b04), reg(h, 22, K(8038b04)) + 0x1a8, 4));
    set(h, 8, (uint32_t)(x[8] + 1));
    write_word(h, K(8038b0c), x[22] + 0x1a8, 4, x[8]);
    set(h, 8, K(ab51000));
    set(h, 8, x[8] + 0xe70);
    set(h, 9, read_word(h, K(8038b18), x[8], 8)); /* LDXR */
    if (x[9]) {
        h->result->stop = K(8038ba4);
        return;
    }
    U owner = read_word(h, K(8038b20), x[8], 8); /* CASA */
    if (!owner)
        write_word(h, K(8038b20), x[8], 8, x[22]);
    set(h, 9, owner);
    compare(h, x[9], 0, 64);
    if (x[9]) {
        h->result->stop = K(8038ba8);
        return;
    }
    set(h, 8, K(ab56000));
    set(h, 8, x[8] + 0x908);
    set(h, 9, read_word(h, K(8038b34), x[8], 8));
    set(h, 10, K(abc7000));
    set(h, 11, read_word(h, K(8038b3c), x[10] + 0x998, 8));
    set(h, 11, x[11] + 0x5d0);
    compare(h, x[9], 0, 64);
    set(h, 8, h->state.cpu.nzcv & 4 ? x[8] : x[11]);
    write_word(h, K(8038b4c), x[8], 8, reg(h, 20, K(8038b4c)));
    write_word(h, K(8038b50), x[10] + 0x998, 8, x[20]);
    set(h, 8, K(ab5d000));
    set(h, 9, read_word(h, K(8038b58), x[8] + 0x8e8, 4));
    set(h, 9, (uint32_t)(x[9] + 1));
    write_word(h, K(8038b60), x[8] + 0x8e8, 4, x[9]);
    set(h, 0, K(ab51000));
    set(h, 0, x[0] + 0xe70);
    set(h, 30, K(8038b70));
    arm_processor_unlock(h);
    set(h, 8, K(ab81000));
    set(h, 8, x[8] + 0xef8);
    U cpu_id = (uint32_t)reg(h, 19, K(8038b78));
    if (cpu_id & UINT64_C(0x80000000))
        cpu_id |= UINT64_C(0xffffffff00000000);
    write_word(h, K(8038b78), x[8] + (cpu_id << 3), 8, reg(h, 20, K(8038b78)));
    U sp = h->state.cpu.sp;
    restore_caller(h, K(8038b7c), sp + 0x30, 29);
    restore_caller(h, K(8038b7c), sp + 0x38, 30);
    for (unsigned i = 0; i < 3; ++i) {
        unsigned first = 20 + i * 2;
        U offset = 0x20 - i * 0x10;
        restore_caller(h, K(8038b80) + i * 4, sp + offset, first);
        restore_caller(h, K(8038b80) + i * 4, sp + offset + 8, first - 1);
    }
    h->state.cpu.sp += 0x40;
    U next = cpu_action(h, 18, K(8038b8c), UINT64_C(0xd65f0fff));
    if (next != K(814fac0))
        stop(h, 4, next, next, 0);
    h->result->value = reg(h, 0, K(8038b8c));
    h->result->stop = next;
    h->result->returned = 1;
}

#endif
