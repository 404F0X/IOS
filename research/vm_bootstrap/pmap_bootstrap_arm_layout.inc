#ifndef PMAP_BOOTSTRAP_ARM_LAYOUT_INC
#define PMAP_BOOTSTRAP_ARM_LAYOUT_INC

/* arm_vm_init's kernel member scan. The same PC and destination table
 * drives arm_vm_layout.c. Here each call also owns its active register
 * bank, typed frame spills and authenticated returns. */
static int arm_find_segment(Context *h, const Query *q, unsigned cursor, unsigned literal) {
    U *x = h->state.cpu.x;
    if (!x[8])
        return 0;
    set(h, cursor, 0);
    set(h, 19, K(700c020));
    set(h, literal, K(0) + q->name);
    do {
        set(h, 9, read_word(h, K(0) + q->type, x[19], 4));
        compare(h, x[9], 0x19, 32);
        if (x[9] == 0x19) {
            set(h, 0, x[19] + 8);
            set(h, 1, x[literal]);
            set(h, 2, 16);
            set(h, 30, K(0) + q->call + 4);
            arm_macho_compare(h);
            if (!(uint32_t)x[0])
                return 1;
            set(h, 8, read_word(h, K(0) + q->reload, K(700c010), 4));
        }
        set(h, 9, read_word(h, K(0) + q->step, x[19] + 4, 4));
        set(h, 19, x[19] + x[9]);
        set(h, cursor, x[cursor] + 1);
        compare(h, x[cursor], x[8], 64);
    } while (x[cursor] < x[8]);
    return 0;
}

static void arm_store_segment(Context *h, const Query *q, int found, unsigned base_page) {
    U *x = h->state.cpu.x;
    /* LASTDATA_CONST and HIB use the opposite LDP register order. */
    unsigned base = q->found_count ? 9 : 8;
    unsigned size = q->found_count ? 8 : 9;
    if (found) {
        set(h, base, read_word(h, K(0) + q->ldp, x[19] + 0x18, 8));
        set(h, size, read_word(h, K(0) + q->ldp, x[19] + 0x20, 8));
        set(h, 10, K(0) + (q->size_var & ~UINT64_C(0xfff)));
        write_word(h, K(0) + q->size_store, K(0) + q->size_var, 8, x[size]);
        if (q->found_count)
            set(h, 8, read_word(h, K(0) + q->found_count, K(700c010), 4));
    } else {
        set(h, base, 0);
        set(h, base == 8 ? 9 : 10, K(0) + (q->size_var & ~UINT64_C(0xfff)));
        write_word(h, K(0) + q->zero_store, K(0) + q->size_var, 8, 0);
    }
    set(h, base_page, K(0) + (q->base_var & ~UINT64_C(0xfff)));
    write_word(h, K(0) + q->base_store, x[base_page] + (q->base_var & 0xfff), 8, x[base]);
}

static void arm_hib_section(Context *h, U call, U segment, U name, U slot) {
    U *x = h->state.cpu.x;
    set(h, 0, K(700c000));
    set(h, 1, segment);
    set(h, 2, name);
    set(h, 30, call + 4);
    arm_macho_section(h);
    set(h, 9, K(79d9000));
    if (x[0]) {
        set(h, 8, read_word(h, call + 12, x[0] + 0x20, 8));
        set(h, 10, read_word(h, call + 12, x[0] + 0x28, 8));
        write_word(h, call + 16, slot, 8, x[10]);
    } else {
        set(h, 8, 0);
        write_word(h, call + 28, slot, 8, 0);
    }
    write_word(h, call + 36, slot + 8, 8, x[8]);
}

static void arm_kernel_layout(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 21, K(700c000));
    set(h, 8, read_word(h, K(8150030), x[21] + 0x10, 4));
    /* The compiler retains these page bases across later comparisons
     * and the fileset pass. X23 holds physmap_end until its spill. */
    const unsigned size_pages[] = {24, 26, 27, 25};
    for (unsigned i = 0; i < sizeof(queries) / sizeof(queries[0]); ++i) {
        const Query *q = &queries[i];
        if (i < sizeof(size_pages) / sizeof(size_pages[0]))
            set(h, size_pages[i], K(0) + (q->size_var & ~UINT64_C(0xfff)));
        unsigned base_page = 10;
        if (i == 3 || i == 16)
            base_page = 28;
        if (i == 15)
            base_page = 26;
        int found = arm_find_segment(h, q, i < 12 ? 22 : 23, 20);
        if (i == 12)
            set(h, 22, reg(h, 26, K(815061c)));
        if (i == 16)
            set(h, 23, reg(h, 28, K(8150804)));
        arm_store_segment(h, q, found, base_page);
        if (i == 10)
            save_caller(h, K(8150550), h->state.cpu.sp + 0x38, 23);
    }

    arm_hib_section(h, K(8150848), K(709e331), K(705b89d), K(79d91a0));
    set(h, 19, K(700c000));
    arm_hib_section(h, K(815088c), K(70a1752), K(705b8a8), K(79d91b0));
    set(h, 8, read_word(h, K(81508b4), x[19] + 0x10, 4));
    int found = arm_find_segment(h, &hib, 20, 21);
    arm_store_segment(h, &hib, found, 9);
    set(h, 21, K(700c000));
    set(h, 8, read_word(h, K(8150944), x[21] + 0x18, 4));
    if (x[8] & UINT64_C(0x80000000)) {
        set(h, 8, K(7ad5000));
        h->result->stop = K(8150950);
    } else {
        h->result->stop = K(8150cb0);
    }
}

#endif
