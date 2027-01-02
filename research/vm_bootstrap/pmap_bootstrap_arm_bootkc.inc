#ifndef PMAP_BOOTSTRAP_ARM_BOOTKC_INC
#define PMAP_BOOTSTRAP_ARM_BOOTKC_INC

/* Actual inlined arm_get_bootkc_ranges_from_DT in arm_vm_init. The five
 * name pointers at K+7A64000 are live fixup outputs, never host literals.
 * SecureDT performs every lookup/property read on this recipient's stack. */
static void arm_bootkc_pages(Context *h) {
    set(h, 9, K(ab81000));
    write_word(h, K(8150f5c), h->state.cpu.x[9] + 0xd98, 4,
               reg(h, 8, K(8150f5c)));
    h->result->stop = K(8150f60);
}

static void arm_bootkc_publish(Context *h) {
    U *x = h->state.cpu.x;
    write_word(h, K(8150f44), reg(h, 24, K(8150f44)) + 0x470, 4,
               reg(h, 8, K(8150f44)));
    set(h, 8, K(abeb000));
    set(h, 8, x[8] + 0x8a8);
    write_word(h, K(8150f50), reg(h, 22, K(8150f50)) + 0x478, 8, x[8]);
    set(h, 8, read_word(h, K(8150f54), reg(h, 25, K(8150f54)) + 0x8fc, 4));
    arm_bootkc_pages(h);
}

static void arm_bootkc_query(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    U table = reg(h, 20, K(8150e74));
    U index = reg(h, 27, K(8150e74));
    set(h, 1, read_word(h, K(8150e74), table + index, 8));
    set(h, 4, read_word(h, K(8150e78), reg(h, 23, K(8150e78)) + 0x3d8, 8));
    set(h, 8, read_word(h, K(8150e7c), reg(h, 19, K(8150e7c)) + 0x3e8, 8));
    set(h, 5, x[8] - x[4]);
    set(h, 2, sp + 0x50);
    set(h, 3, sp + 0x4c);
    set(h, 0, reg(h, 21, K(8150e8c)));
    set(h, 30, K(8150e94));
    h->result->stop = K(8700d6c);
}

/* Return from the real SecureDTGetProperty: successful 16-byte ranges use
 * their actual property backing; failed or other-sized properties advance. */
static void arm_bootkc_result(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    set(h, 8, read_word(h, K(8150e94), sp + 0x4c, 4));
    U value = reg(h, 0, K(8150e98));
    compare(h, value, 1, 32);
    if (h->state.cpu.nzcv & 4)
        compare(h, x[8], 16, 32); /* CCMP W8,#16,#0,EQ at 8150E9C */
    else
        h->state.cpu.nzcv = 0;
    if (h->state.cpu.nzcv & 4) {
        set(h, 8, read_word(h, K(8150ea4), sp + 0x50, 8));
        set(h, 9, read_word(h, K(8150ea8), x[8], 8));
        write_word(h, K(8150eac), reg(h, 28, K(8150eac)) - 8, 8, x[9]);
        U address = x[8];
        U start = read_word(h, K(8150eb0), address, 8);
        U size = read_word(h, K(8150eb0), address + 8, 8);
        set(h, 10, start);
        set(h, 8, size);
        set(h, 8, x[8] + x[10]);
        set(h, 9, x[8] - x[9]);
        write_word(h, K(8150ebc), reg(h, 28, K(8150ebc)), 8, x[8]);
        set(h, 8, read_word(h, K(8150ec0), reg(h, 26, K(8150ec0)) + 0x8f8, 4));
        set(h, 8, (uint32_t)(x[8] + 1));
        write_word(h, K(8150ec8), x[26] + 0x8f8, 4, x[8]);
        set(h, 8, x[9] >> 14);
        set(h, 9, read_word(h, K(8150ed0), reg(h, 25, K(8150ed0)) + 0x8fc, 4));
        set(h, 8, (uint32_t)(x[9] + x[8]));
        write_word(h, K(8150ed8), x[25] + 0x8fc, 4, x[8]);
    }
    set(h, 27, reg(h, 27, K(8150e64)) + 8);
    set(h, 28, reg(h, 28, K(8150e68)) + 16);
    compare(h, x[27], 0x28, 64);
    if (!(h->state.cpu.nzcv & 4)) {
        arm_bootkc_query(h);
        return;
    }
    set(h, 8, read_word(h, K(8150f34), reg(h, 26, K(8150f34)) + 0x8f8, 4));
    set(h, 23, K(79d9000));
    set(h, 21, K(700c000));
    set(h, 21, x[21]); /* ADD X21,X21,#0 at 8150F40 */
    arm_bootkc_publish(h);
}

static void arm_bootkc_lookup(Context *h) {
    U *x = h->state.cpu.x;
    U value = reg(h, 0, K(8150e38));
    compare(h, value, 1, 32);
    if ((uint32_t)value != 1) {
        set(h, 8, 0);
        write_word(h, K(8150f28), reg(h, 24, K(8150f28)) + 0x470, 4, 0);
        write_word(h, K(8150f2c), reg(h, 22, K(8150f2c)) + 0x478, 8, 0);
        arm_bootkc_pages(h);
        return;
    }
    set(h, 27, 0);
    set(h, 28, K(abeb000));
    set(h, 28, x[28] + 0x8b0);
    set(h, 21, read_word(h, K(8150e4c), h->state.cpu.sp + 0x58, 8));
    set(h, 23, K(7ad5000));
    set(h, 19, K(7ad5000));
    set(h, 20, K(7a64000));
    set(h, 20, x[20]); /* ADD X20,X20,#0 at 8150E5C */
    arm_bootkc_query(h);
}

static void arm_bootkc(Context *h) {
    U *x = h->state.cpu.x;
    U sp = h->state.cpu.sp;
    write_word(h, K(8150e04), sp + 0x50, 8, 0);
    write_word(h, K(8150e04), sp + 0x58, 8, 0);
    set(h, 24, K(7a65000));
    write_word(h, K(8150e0c), sp + 0x4c, 4, 0);
    set(h, 22, K(7a65000));
    set(h, 25, K(abeb000));
    set(h, 26, K(abeb000));
    set(h, 8, read_word(h, K(8150e1c), x[26] + 0x8f8, 4));
    if (x[8]) {
        arm_bootkc_publish(h); /* actual cached-range branch to 8150F44 */
        return;
    }
    set(h, 1, K(708d000));
    set(h, 1, x[1] + 0xc6f);
    set(h, 2, sp + 0x58);
    set(h, 0, 0);
    set(h, 30, K(8150e38));
    h->result->stop = K(8700a50);
}

#endif
