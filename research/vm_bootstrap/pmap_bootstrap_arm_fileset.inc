#ifndef PMAP_BOOTSTRAP_ARM_FILESET_INC
#define PMAP_BOOTSTRAP_ARM_FILESET_INC

/* Query/Q come from arm_vm_layout_queries.h. The six compiler-inlined
 * searches use the same Mach-O algorithm as arm_vm_layout.c, preserving
 * each actual register, flag, access PC and nested strncmp invocation. */
static void arm_fileset_pair(Context *h, U pc, U address,
                             unsigned first, unsigned second) {
    U a = read_word(h, pc, address, 8);
    U b = read_word(h, pc, address + 8, 8);
    set(h, first, a);
    set(h, second, b);
}

static void arm_fileset_segment(Context *h, unsigned which) {
    const Query *q = &arm_fileset_queries[which];
    const U base = K(0);
    U *x = h->state.cpu.x;
    int found = 0;
    if (reg(h, 8, base + q->type - 0x2c)) {
        set(h, 20, 0);
        set(h, 19, reg(h, 25, base + q->type - 0x24) + 0x20);
        set(h, 21, base + (q->name & ~UINT64_C(0xfff)));
        set(h, 21, x[21] + (q->name & 0xfff));
        for (;;) {
            set(h, 9, read_word(h, base + q->type,
                               reg(h, 19, base + q->type), 4));
            compare(h, x[9], 0x19, 32);
            if ((uint32_t)x[9] == 0x19) {
                set(h, 0, reg(h, 19, base + q->call - 12) + 8);
                set(h, 1, reg(h, 21, base + q->call - 8));
                set(h, 2, 16);
                set(h, 30, base + q->call + 4);
                arm_macho_compare(h);
                if (!(uint32_t)reg(h, 0, base + q->call + 4)) {
                    found = 1;
                    break;
                }
                set(h, 8, read_word(h, base + q->reload,
                                   reg(h, 25, base + q->reload) + 0x10, 4));
            }
            set(h, 9, read_word(h, base + q->step,
                               reg(h, 19, base + q->step) + 4, 4));
            set(h, 19, x[19] + x[9]);
            set(h, 20, reg(h, 20, base + q->step + 8) + 1);
            U count = reg(h, 8, base + q->step + 12);
            compare(h, x[20], count, 64);
            if (x[20] >= count)
                break;
        }
    }

    if (which < 3) {
        if (found) {
            arm_fileset_pair(h, base + q->ldp,
                             reg(h, 19, base + q->ldp) + 0x18, 10, 9);
            set(h, 8, K(79d9000));
            write_word(h, base + q->size_store, x[8] + (q->size_var & 0xfff), 8, x[9]);
            set(h, 8, read_word(h, base + q->found_count,
                               reg(h, 25, base + q->found_count) + 0x10, 4));
        } else {
            set(h, 9, 0);
            set(h, 10, 0);
            set(h, 11, K(79d9000));
            write_word(h, base + q->zero_store, x[11] + (q->size_var & 0xfff), 8, 0);
        }
        set(h, 11, K(79d9000));
        write_word(h, base + q->base_store, x[11] + (q->base_var & 0xfff), 8, x[10]);
    } else if (which == 3) {
        if (found) {
            arm_fileset_pair(h, base + q->ldp,
                             reg(h, 19, base + q->ldp) + 0x18, 9, 8);
            write_word(h, base + q->size_store,
                       reg(h, 24, base + q->size_store) + 0xd28, 8, x[8]);
            set(h, 8, read_word(h, base + q->found_count,
                               reg(h, 25, base + q->found_count) + 0x10, 4));
        } else {
            set(h, 9, 0);
            write_word(h, base + q->zero_store,
                       reg(h, 24, base + q->zero_store) + 0xd28, 8, 0);
        }
        set(h, 10, K(7a92000));
        write_word(h, base + q->base_store, x[10] + 0xd10, 8, x[9]);
    } else if (which == 4) {
        if (found) {
            arm_fileset_pair(h, base + q->ldp,
                             reg(h, 19, base + q->ldp) + 0x18, 9, 8);
            set(h, 10, K(79d9000));
            write_word(h, base + q->size_store, x[10] + 0xc8, 8, x[8]);
            set(h, 8, read_word(h, base + q->found_count,
                               reg(h, 25, base + q->found_count) + 0x10, 4));
        } else {
            set(h, 9, 0);
            set(h, 10, K(79d9000));
            write_word(h, base + q->zero_store, x[10] + 0xc8, 8, 0);
        }
        set(h, 10, K(79d9000));
        write_word(h, base + q->base_store, x[10] + 0xc0, 8, x[9]);
    } else {
        if (found) {
            arm_fileset_pair(h, base + q->ldp,
                             reg(h, 19, base + q->ldp) + 0x18, 8, 9);
            set(h, 10, K(79d9000));
            write_word(h, base + q->size_store, x[10] + 0xa8, 8, x[9]);
        } else {
            set(h, 8, 0);
            set(h, 9, K(79d9000));
            write_word(h, base + q->zero_store, x[9] + 0xa8, 8, 0);
        }
        set(h, 9, K(7a92000));
        write_word(h, base + q->base_store, x[9] + 0xd18, 8, x[8]);
    }
}

/* Also callable directly at 8150CB0 after the non-fileset TBZ at 8150948.
 * X23..X28 are the caller's live compiler bases, never substituted globals. */
static void arm_publish_layout(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, K(8150cb0), reg(h, 23, K(8150cb0)) + 0x10, 8));
    set(h, 9, read_word(h, K(8150cb4), reg(h, 25, K(8150cb4)) + 0x128, 8));
    set(h, 9, x[9] + x[8]);
    set(h, 10, K(79d9000));
    write_word(h, K(8150cc0), x[10] + 0x200, 8, x[9]);
    set(h, 9, K(79d9000));
    set(h, 9, read_word(h, K(8150cc8), x[9] + 0x158, 8));
    set(h, 10, K(79d9000));
    write_word(h, K(8150cd0), x[10] + 0x208, 8, x[9]);
    set(h, 10, K(79d9000));
    set(h, 10, read_word(h, K(8150cd8), x[10] + 0x150, 8));
    set(h, 9, x[10] + x[9]);
    set(h, 10, K(79d9000));
    write_word(h, K(8150ce4), x[10] + 0x210, 8, x[9]);
    set(h, 9, K(79d8000));
    set(h, 9, read_word(h, K(8150cec), x[9] + 0x968, 8));
    if (!x[9])
        stop(h, 4, K(8150ee0), K(8150ee0), 0);
    set(h, 10, 0x3fff);
    set(h, 9, adds(h, x[9], x[10]));
    if (h->state.cpu.nzcv & 2)
        stop(h, 4, K(8151614), K(8151614), 0);
    set(h, 9, x[9] & ~UINT64_C(0x3fff));
    set(h, 10, K(79d9000));
    write_word(h, K(8150d08), x[10] + 0x70, 8, x[9]);
    set(h, 9, 0x4000);
    set(h, 10, K(aba3000));
    write_word(h, K(8150d14), x[10] + 0xa70, 8, x[9]);
    set(h, 9, 0x3fff);
    set(h, 10, K(aba2000));
    write_word(h, K(8150d20), x[10] + 0xab8, 8, x[9]);
    set(h, 9, 14);
    set(h, 10, K(ab82000));
    write_word(h, K(8150d2c), x[10] + 0x148, 4, x[9]);
    set(h, 9, K(8740000));
    set(h, 9, x[9] + 8);
    set(h, 10, K(79d9000));
    write_word(h, K(8150d3c), x[10] + 0x218, 8, x[8]);
    set(h, 8, K(79d9000));
    write_word(h, K(8150d44), x[8] + 0x220, 8, x[9]);
    set(h, 8, K(7a92000));
    set(h, 8, read_word(h, K(8150d4c), x[8] + 0xd10, 8));
    set(h, 9, K(7a9a000));
    write_word(h, K(8150d54), x[9] + 0xa30, 8, x[8]);
    set(h, 9, read_word(h, K(8150d58), reg(h, 24, K(8150d58)) + 0xd28, 8));
    set(h, 10, read_word(h, K(8150d5c), reg(h, 27, K(8150d5c)) + 0xd8, 8));
    set(h, 9, x[9] + x[8]);
    set(h, 11, x[10] + x[9]);
    set(h, 12, K(79d9000));
    write_word(h, K(8150d6c), x[12] + 0x228, 8, x[9]);
    set(h, 12, K(79d9000));
    write_word(h, K(8150d74), x[12] + 0x230, 8, x[8]);
    set(h, 8, read_word(h, K(8150d78), reg(h, 22, K(8150d78)) + 0xd0, 8));
    set(h, 10, x[10] | x[8]);
    set(h, 8, x[11] + x[8]);
    compare(h, x[10], 0, 64);
    set(h, 8, x[10] ? x[8] : x[9]);
    set(h, 9, K(79d9000));
    write_word(h, K(8150d90), x[9] + 0x238, 8, x[8]);
    set(h, 8, K(79d9000));
    set(h, 8, read_word(h, K(8150d98), x[8] + 0xc0, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(8150da0), x[9] + 0x240, 8, x[8]);
    set(h, 9, K(79d9000));
    set(h, 9, read_word(h, K(8150da8), x[9] + 0xc8, 8));
    set(h, 8, x[9] + x[8]);
    set(h, 9, K(79d9000));
    write_word(h, K(8150db4), x[9] + 0x248, 8, x[8]);
    set(h, 8, K(7a92000));
    set(h, 8, read_word(h, K(8150dbc), x[8] + 0xd18, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(8150dc4), x[9] + 0x250, 8, x[8]);
    set(h, 9, K(79d9000));
    set(h, 9, read_word(h, K(8150dcc), x[9] + 0xa8, 8));
    set(h, 8, x[9] + x[8]);
    set(h, 9, K(79d9000));
    write_word(h, K(8150dd8), x[9] + 0x258, 8, x[8]);
    set(h, 8, K(79d9000));
    set(h, 8, read_word(h, K(8150de0), x[8] + 0x178, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(8150de8), x[9] + 0x260, 8, x[8]);
    set(h, 9, K(79d9000));
    set(h, 9, read_word(h, K(8150df0), x[9] + 0x170, 8));
    set(h, 8, x[9] + x[8]);
    set(h, 9, K(79d9000));
    write_word(h, K(8150dfc), x[9] + 0x268, 8, x[8]);
    set(h, 30, K(8150e04));
    h->result->stop = K(8151668);
}

static void arm_fileset(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 25, read_word(h, K(8150950), reg(h, 8, K(8150950)) + 0x400, 8));
    set(h, 8, read_word(h, K(8150954), x[25] + 0x10, 4));
    arm_fileset_segment(h, 0);
    set(h, 11, read_word(h, K(81509dc), reg(h, 26, K(81509dc)) + 0x188, 8));
    set(h, 12, K(79d9000));
    set(h, 12, read_word(h, K(81509e4), x[12] + 0x180, 8));
    set(h, 11, x[12] + x[11]);
    set(h, 10, x[10] - x[11]);
    set(h, 12, K(79d9000));
    write_word(h, K(81509f4), x[12] + 0x120, 8, x[11]);
    set(h, 9, x[10] + x[9]);
    write_word(h, K(81509fc), reg(h, 27, K(81509fc)) + 0xd8, 8, x[9]);
    arm_fileset_segment(h, 1);
    set(h, 11, read_word(h, K(8150a80), reg(h, 28, K(8150a80)) + 0x198, 8));
    set(h, 12, K(79d9000));
    set(h, 12, read_word(h, K(8150a88), x[12] + 0x190, 8));
    set(h, 11, x[12] + x[11]);
    set(h, 10, x[10] - x[11]);
    set(h, 12, K(79d9000));
    write_word(h, K(8150a98), x[12] + 0x118, 8, x[11]);
    set(h, 9, x[10] + x[9]);
    write_word(h, K(8150aa0), reg(h, 22, K(8150aa0)) + 0xd0, 8, x[9]);
    arm_fileset_segment(h, 2);
    set(h, 11, K(79d9000));
    set(h, 11, read_word(h, K(8150b28), x[11] + 0x178, 8));
    set(h, 9, x[9] + x[10]);
    set(h, 9, x[9] - x[11]);
    set(h, 10, K(79d9000));
    write_word(h, K(8150b38), x[10] + 0x170, 8, x[9]);
    arm_fileset_segment(h, 3);
    arm_fileset_segment(h, 4);
    arm_fileset_segment(h, 5);
    set(h, 25, K(79d9000));
    set(h, 21, K(700c000));
    set(h, 21, x[21]); /* ADD X21,X21,#0 at 8150CAC */
    arm_publish_layout(h);
}

#endif
