#ifndef PMAP_BOOTSTRAP_ARM_VM_TAIL_INC
#define PMAP_BOOTSTRAP_ARM_VM_TAIL_INC

/* Actual arm_vm_init suffix. Source algorithm: arm_vm_offsets.c and public
 * arm_init_sptm.c:1503..1515,1726..1777. All image links and command bytes
 * remain real bus inputs; missing SPTM/TXM handoff fields stop at their LDR. */
typedef struct {
    U entry, find_type, find_step, comparison, base_load, base_store;
    U slid_reload, slide_store, count_load, max_type, max_pair, max_step;
    U top_store, slid_top_store, output;
} ArmVmTailImageSites;

static const ArmVmTailImageSites arm_vm_tail_images[] = {
    {K(81510e0),K(8151118),K(815110c),K(8151130),K(8151140),K(8151144),
     K(8151148),K(8151150),K(8151154),K(8151174),K(8151180),K(8151164),
     K(81511a0),K(81511a8),0x220},
    {K(81511ac),K(81511e4),K(81511d8),K(81511fc),K(815120c),K(8151210),
     K(8151214),K(815121c),K(8151220),K(8151244),K(8151250),K(8151234),
     K(8151274),K(815127c),0x248},
};

/* The two inlined scans have the same source algorithm, with a live
 * BootArgs-carrier reload in the second scan. No command/segment result is
 * installed: both __TEXT and the maximum address are computed from RAM. */
static void arm_vm_tail_image(Context *h, unsigned txm) {
    const ArmVmTailImageSites *p = &arm_vm_tail_images[txm];
    U *x = h->state.cpu.x;
    set(h, 8, read_word(h, p->entry, reg(h, 25, p->entry) + 0x4b0, 8));
    set(h, 8, read_word(h, p->entry + 4, x[8] + 0x60, 8));
    set(h, 19, read_word(h, p->entry + 8, x[8] + (txm ? 0x20 : 0x10), 8));
    set(h, 8, K(7ad5000));
    write_word(h, p->entry + 16, x[8] + p->output + 0x10, 8, x[19]);
    set(h, 21, x[19] + 0x20);
    set(h, 22, 1);
    set(h, 20, K(70a2000));
    set(h, 20, x[20] + 0x21a);
    set(h, 23, x[21]);
    for (;;) {
        set(h, 8, read_word(h, p->find_type, reg(h, 23, p->find_type), 4));
        compare(h, x[8], 0x19, 32);
        if ((uint32_t)x[8] == 0x19) {
            set(h, 0, reg(h, 23, p->comparison - 12) + 8);
            set(h, 1, reg(h, 20, p->comparison - 8));
            set(h, 2, 16);
            set(h, 30, p->comparison + 4);
            arm_macho_compare(h);
            if (!(uint32_t)reg(h, 0, p->comparison + 4))
                break;
        }
        set(h, 8, read_word(h, p->find_step, reg(h, 23, p->find_step) + 4, 4));
        set(h, 23, x[23] + x[8]);
        set(h, 22, reg(h, 22, p->find_step + 8) + 1);
    }
    set(h, 9, K(7ad5000));
    set(h, 9, x[9] + p->output);
    set(h, 8, read_word(h, p->base_load, reg(h, 23, p->base_load) + 0x18, 8));
    write_word(h, p->base_store, x[9], 8, x[8]);
    set(h, 10, read_word(h, p->slid_reload, x[9] + 0x10, 8));
    set(h, 8, x[10] - x[8]);
    write_word(h, p->slide_store, x[9] + 0x20, 8, x[8]);
    set(h, 9, read_word(h, p->count_load, reg(h, 19, p->count_load) + 0x10, 4));
    if (x[9]) {
        set(h, 10, 0);
        if (txm)
            set(h, 19, read_word(h, K(815122c), h->state.cpu.sp + 0x40, 8));
        for (;;) {
            set(h, 11, read_word(h, p->max_type, reg(h, 21, p->max_type), 4));
            compare(h, x[11], 0x19, 32);
            if ((uint32_t)x[11] == 0x19) {
                U address = reg(h, 21, p->max_pair) + 0x18;
                U start = read_word(h, p->max_pair, address, 8);
                U size = read_word(h, p->max_pair, address + 8, 8);
                set(h, 11, start);
                set(h, 12, size);
                set(h, 11, x[12] + x[11]);
                U top = reg(h, 10, p->max_pair + 8);
                compare(h, x[11], top, 64);
                set(h, 10, x[11] > top ? x[11] : top);
            }
            set(h, 11, read_word(h, p->max_step, reg(h, 21, p->max_step) + 4, 4));
            set(h, 21, x[21] + x[11]);
            U count = reg(h, 9, p->max_step + 8);
            set(h, 9, count - 1);
            compare(h, count, 1, 64);
            if (h->state.cpu.nzcv & 4)
                break;
        }
    } else {
        set(h, 10, 0);
        if (txm)
            set(h, 19, read_word(h, K(8151268), h->state.cpu.sp + 0x40, 8));
    }
    set(h, 9, K(7ad5000));
    set(h, 9, x[9] + p->output + 8);
    write_word(h, p->top_store, x[9], 8, x[10]);
    set(h, 8, reg(h, 8, p->top_store + 4) + x[10]);
    write_word(h, p->slid_top_store, x[9] + 0x10, 8, x[8]);
}

static void arm_vm_tail_bounds(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, K(7ad5000));
    set(h, 8, read_word(h, K(8151034), x[8] + 0x490, 8));
    set(h, 11, K(7a93000));
    set(h, 9, read_word(h, K(815103c), reg(h, 24, K(815103c)) + 0xfb0, 8));
    set(h, 10, K(79d9000));
    set(h, 10, read_word(h, K(8151044), x[10] + 0xe8, 8));
    set(h, 11, read_word(h, K(8151048), x[11] + 0xb30, 8));
    set(h, 10, x[9] - x[10]);
    set(h, 10, x[10] + x[11]);
    set(h, 11, K(ab9a000));
    write_word(h, K(8151058), x[11] + 0x148, 8, x[10]);
    set(h, 10, K(aba2000));
    write_word(h, K(8151060), x[10] + 0xac0, 8, x[9]);
    set(h, 9, K(7ad5000));
    write_word(h, K(8151068), x[9] + 0x210, 8, x[8]);
    set(h, 8, read_word(h, K(815106c), reg(h, 23, K(815106c)) + 0x10, 8));
    set(h, 9, K(7a92000));
    write_word(h, K(8151074), x[9] + 0xd38, 8, x[8]);
    set(h, 9, read_word(h, K(8151078), reg(h, 21, K(8151078)) + 0x18, 4));
    if (x[9] & UINT64_C(0x80000000)) {
        set(h, 8, K(79d9000));
        set(h, 9, read_word(h, K(81510b0), x[8] + 0x140, 8));
        set(h, 8, K(79d9000));
        set(h, 8, x[8] + 0x250);
        set(h, 10, K(79d9000));
        set(h, 10, x[10] + 0x148);
    } else {
        set(h, 9, K(79d9000));
        set(h, 9, read_word(h, K(8151084), x[9] + 0x128, 8));
        set(h, 10, K(79d9000));
        set(h, 10, read_word(h, K(815108c), x[10] + 0x130, 8));
        set(h, 8, x[9] + x[8]);
        set(h, 9, x[8] + x[10]);
        set(h, 8, K(79d9000));
        set(h, 8, x[8] + 0x248);
        set(h, 10, K(79d9000));
        set(h, 10, x[10] + 0x140);
    }
    set(h, 10, read_word(h, K(81510c4), x[10], 8));
    set(h, 9, x[9] + x[10]);
    set(h, 10, K(7a91000));
    write_word(h, K(81510d0), x[10] + 0xc78, 8, x[9]);
    set(h, 8, read_word(h, K(81510d4), x[8], 8));
    set(h, 9, K(7ad5000));
    write_word(h, K(81510dc), x[9] + 0x218, 8, x[8]);
    arm_vm_tail_image(h, 0);
    arm_vm_tail_image(h, 1);
    set(h, 8, 0x1ffffff);
    set(h, 9, read_word(h, K(8151284), h->state.cpu.sp + 0x38, 8));
    set(h, 21, x[9] + x[8]);
    set(h, 20, x[21] & ~UINT64_C(0x1ffffff));
    set(h, 0, x[20]);
    set(h, 30, K(8151298));
    h->result->stop = K(8141acc); /* actual BL target; callee has not run */
}

static void arm_vm_tail(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 8, K(7a65000));
    set(h, 8, x[8] + 0x238);
    set(h, 9, K(abeb000));
    write_word(h, K(8150f6c), x[9] + 0xb68, 8, x[8]);
    set(h, 8, 1);
    set(h, 9, K(79d8000));
    write_word(h, K(8150f78), x[9] + 0x9dc, 4, x[8]);
    set(h, 19, K(79d9000));
    set(h, 0, read_word(h, K(8150f80), x[19] + 0x50, 8));
    set(h, 24, K(ab9b000));
    set(h, 25, K(7ad5000));
    if (x[0]) {
        set(h, 20, K(79d9000));
        set(h, 1, read_word(h, K(8150f94), x[20] + 0x58, 8));
        if (x[1]) {
            set(h, 30, K(8150fa0));
            h->result->stop = K(814f0d8); /* actual arm_auxkc_init call */
            return;
        }
    }
    arm_vm_tail_bounds(h);
}

#endif
