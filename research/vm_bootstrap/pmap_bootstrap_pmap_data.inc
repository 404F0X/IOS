#ifndef PMAP_BOOTSTRAP_PMAP_DATA_INC
#define PMAP_BOOTSTRAP_PMAP_DATA_INC

/* 21G93 pmap_data_bootstrap and pmap_compute_pv_targets. Source guidance:
 * xnu-10063.141.1/osfmk/arm64/sptm/pmap/pmap_data.c:276..385,1104..1138.
 * Enter through the saved CPU6 pmap BL, with its real stack and PAuth bank.
 * SecureDT runs the existing typed services on exactly this bus and CPU. */
static void pmap_data_dt_service(Context *h, U entry, U caller) {
    pmap_bootstrap_dt_result step;
    vm_pmap_bootstrap_dt_service(h->bus, entry, &h->state, &step, &h->state);
    h->result->reads += step.reads;
    h->result->writes += step.writes;
    h->result->actions += step.actions;
    if (step.status) {
        h->result->pending = step.pending;
        stop(h, step.status, step.stop, step.missing, step.width);
    }
    if (!step.returned || step.stop != caller)
        stop(h, 4, step.stop, step.stop, 0);
}

static int pmap_data_pv_targets(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(814cc68), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x60;
    U sp = h->state.cpu.sp;
    save_caller(h, K(814cc70), sp + 0x30, 22);
    save_caller(h, K(814cc70), sp + 0x38, 21);
    save_caller(h, K(814cc74), sp + 0x40, 20);
    save_caller(h, K(814cc74), sp + 0x48, 19);
    save_caller(h, K(814cc78), sp + 0x50, 29);
    save_caller(h, K(814cc78), sp + 0x58, 30);
    set(h, 29, sp + 0x50);
    write_word(h, K(814cc80), sp + 0x20, 8, 0);
    write_word(h, K(814cc80), sp + 0x28, 8, 0);
    write_word(h, K(814cc84), sp + 0x1c, 4, 0);
    set(h, 1, K(70af000));
    set(h, 1, x[1] + 0x8dc);
    set(h, 2, sp + 0x28);
    set(h, 0, 0);
    set(h, 30, K(814cc9c));
    pmap_data_dt_service(h, K(8700a50), K(814cc9c));
    set(h, 19, read_word(h, K(814cc9c), sp + 0x28, 8));
    set(h, 20, K(7ad5000));
    static const U root_pc[] = {K(814cca4), K(814ccf0), K(814cd38)};
    static const U end_pc[] = {K(814ccac), K(814ccf4), K(814cd3c)};
    static const U key[] = {0x72, 0xb6, 0x104};
    static const U ret[] = {K(814cccc), K(814cd14), K(814cd5c)};
    static const U length_pc[] = {K(814ccd4), K(814cd1c), K(814cd64)};
    static const U pointer_pc[] = {K(814cce0), K(814cd28), K(814cd70)};
    static const U value_pc[] = {K(814cce4), K(814cd2c), K(814cd74)};
    static const U store_pc[] = {K(814ccec), K(814cd34), K(814cd7c)};
    static const U panic[] = {K(814cd94), K(814cdb0), K(814cdcc)};
    static const U message[] = {0x80, 0xc9, 0x115};
    static const U line[] = {0x461, 0x468, 0x46f};
    for (unsigned i = 0; i < 3; ++i) {
        set(h, 4, read_word(h, root_pc[i], reg(h, 20, root_pc[i]) + 0x3d8, 8));
        if (!i)
            set(h, 21, K(7ad5000));
        set(h, 8, read_word(h, end_pc[i], reg(h, 21, end_pc[i]) + 0x3e8, 8));
        set(h, 5, x[8] - x[4]);
        set(h, 1, K(705b000));
        set(h, 1, x[1] + key[i]);
        set(h, 2, sp + 0x20);
        set(h, 3, sp + 0x1c);
        set(h, 0, reg(h, 19, ret[i] - 8));
        set(h, 30, ret[i]);
        pmap_data_dt_service(h, K(8700d6c), ret[i]);
        compare(h, x[0], 1, 32);
        if ((uint32_t)x[0] != 1)
            continue;
        set(h, 8, read_word(h, length_pc[i], sp + 0x1c, 4));
        compare(h, x[8], 4, 32);
        if (x[8] != 4) {
            set(h, 8, K(705b000));
            set(h, 8, x[8] + 0x3d);
            set(h, 9, line[i]);
            write_word(h, panic[i] + 12, sp, 8, x[8]);
            write_word(h, panic[i] + 12, sp + 8, 8, x[9]);
            set(h, 0, K(705b000));
            set(h, 0, x[0] + message[i]);
            set(h, 30, panic[i] + 28);
            h->result->stop = K(872d078);
            return 0;
        }
        set(h, 8, read_word(h, pointer_pc[i], sp + 0x20, 8));
        set(h, 8, read_word(h, value_pc[i], x[8], 4));
        set(h, 9, K(ab2f000));
        write_word(h, store_pc[i], x[9] + 0x990 + 4 * i, 4, x[8]);
    }
    restore_caller(h, K(814cd80), sp + 0x50, 29);
    restore_caller(h, K(814cd80), sp + 0x58, 30);
    restore_caller(h, K(814cd84), sp + 0x40, 20);
    restore_caller(h, K(814cd84), sp + 0x48, 19);
    restore_caller(h, K(814cd88), sp + 0x30, 22);
    restore_caller(h, K(814cd88), sp + 0x38, 21);
    h->state.cpu.sp += 0x60;
    U next = cpu_action(h, 18, K(814cd90), UINT64_C(0xd65f0fff));
    if (next != K(814ca78))
        stop(h, 4, next, next, 0);
    return 1;
}

static void pmap_bootstrap_data(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, K(8141be4)); /* 8141BE0 BL 814CA24 */
    set(h, 30, cpu_action(h, 17, K(814ca24), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x70;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned first = 26 - 2 * i;
        save_caller(h, K(814ca2c) + 4 * i, sp + 0x20 + 16 * i, first);
        save_caller(h, K(814ca2c) + 4 * i, sp + 0x28 + 16 * i, first - 1);
    }
    save_caller(h, K(814ca3c), sp + 0x60, 29);
    save_caller(h, K(814ca3c), sp + 0x68, 30);
    set(h, 29, sp + 0x60);
    set(h, 22, 0x275);
    set(h, 21, K(79d8000));
    write_word(h, K(814ca4c), x[21] + 0x8c0, 4, x[22]);
    set(h, 8, 0x3b00);
    set(h, 9, K(79d8000));
    write_word(h, K(814ca58), x[9] + 0x8c4, 4, x[8]);
    set(h, 8, K(ab9b000));
    set(h, 23, read_word(h, K(814ca60), x[8] + 0xfb0, 8));
    set(h, 24, x[23] >> 14);
    set(h, 25, 0x3fff);
    set(h, 8, x[25] + ((U)(uint32_t)x[24] << 3));
    set(h, 26, x[8] & UINT64_C(0xfffffc000));
    set(h, 30, K(814ca78));
    if (!pmap_data_pv_targets(h))
        return;
    set(h, 0, K(7a64000));
    set(h, 0, x[0] + 0xc80);
    set(h, 1, K(7a64000));
    set(h, 1, x[1] + 0xc88);
    set(h, 30, K(814ca8c));
    /* Actual libsptm_get_io_ranges 8727314: no inventory is synthesized. */
    set(h, 8, x[0]);
    set(h, 0, 2);
    if (x[8] && x[1]) {
        set(h, 0, 0);
        set(h, 9, K(7ad6000));
        set(h, 9, read_word(h, K(8727330), x[9] + 0x4d0, 8));
        write_word(h, K(8727334), x[8], 8, x[9]);
        set(h, 8, K(7ad6000));
        set(h, 8, read_word(h, K(872733c), x[8] + 0x4d8, 4));
        write_word(h, K(8727340), x[1], 4, x[8]);
    }
    U next = reg(h, 30, K(8727344));
    if (next != K(814ca8c))
        stop(h, 4, next, next, 0);
    h->result->stop = next;
}

#endif
