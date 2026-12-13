#ifndef PMAP_BOOTSTRAP_ARM_VM_ENTRY_INC
#define PMAP_BOOTSTRAP_ARM_VM_ENTRY_INC

/* arm_vm_handoff.c:memory_prefix on the live arm_init stack. The saved
 * register origins, NZCV and the signed return address survive to layout. */
static void arm_vm_entry(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(814fedc), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0xc0;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 5; ++i) {
        U pc = K(814fee4) + 4 * i;
        unsigned first = 28 - 2 * i;
        save_caller(h, pc, sp + 0x60 + 16 * i, first);
        save_caller(h, pc, sp + 0x68 + 16 * i, first - 1);
    }
    save_caller(h, K(814fef8), sp + 0xb0, 29);
    save_caller(h, K(814fef8), sp + 0xb8, 30);
    set(h, 29, sp + 0xb0);

    U args = reg(h, 1, K(814ff00));
    set(h, 8, read_word(h, K(814ff00), args + 8, 8));
    set(h, 9, read_word(h, K(814ff00), args + 0x10, 8));
    set(h, 10, K(7a64000));
    write_word(h, K(814ff08), x[10] + 0xca0, 8, x[8]);
    set(h, 20, K(7a93000));
    write_word(h, K(814ff10), x[20] + 0xb30, 8, x[9]);
    set(h, 8, read_word(h, K(814ff14), args + 0x18, 8));
    set(h, 10, K(79d9000));
    write_word(h, K(814ff1c), x[10] + 0xf0, 8, x[8]);

    /* The end is rounded down before subtracting physBase. The initial
     * aligned size is retained separately even if the caller supplied a cap. */
    set(h, 8, ((x[8] + x[9]) & ~UINT64_C(0x3fff)) - x[9]);
    set(h, 19, K(ab9b000));
    write_word(h, K(814ff30), x[19] + 0xfb0, 8, x[8]);
    set(h, 9, K(7a93000));
    write_word(h, K(814ff38), x[9] + 0xb38, 8, x[8]);
    set(h, 9, read_word(h, K(814ff3c), args + 0x478, 8));
    compare(h, x[9], 0, 64);
    if (!x[9])
        set(h, 9, x[8]);
    set(h, 10, K(ab8e000));
    write_word(h, K(814ff4c), x[10] + 0xdf8, 8, x[9]);
    U cap = reg(h, 0, K(814ff50));
    if (cap) {
        compare(h, x[8], cap, 64);
        if (x[8] > cap) {
            write_word(h, K(814ff5c), x[19] + 0xfb0, 8, cap);
            set(h, 8, cap);
            set(h, 9, cap);
        }
    }
    set(h, 10, K(aba1000));
    write_word(h, K(814ff6c), x[10] + 0x328, 8, x[9]);
    set(h, 9, UINT64_C(0x47ffffffff));
    compare(h, x[8], x[9], 64);
    if (x[8] >= x[9]) {
        h->result->stop = K(81515e4);
        return;
    }

    set(h, 8, K(7ad5000));
    set(h, 8, read_word(h, K(814ff84), x[8] + 0x4b0, 8));
    set(h, 9, read_word(h, K(814ff88), x[8] + 8, 8));
    set(h, 23, read_word(h, K(814ff88), x[8] + 0x10, 8));
    set(h, 8, K(7a65000));
    write_word(h, K(814ff90), x[8] + 0x690, 8, x[9]);
    set(h, 8, K(7a9a000));
    write_word(h, K(814ff98), x[8] + 0xa38, 8, x[23]);
    set(h, 8, K(7a64000));
    write_word(h, K(814ffa0), x[8] + 0xc90, 8, x[23]);
    set(h, 8, UINT64_C(0xfffffe9000000000));
    compare(h, x[23], x[8], 64);
    if (x[23] >= x[8]) {
        h->result->stop = K(81515f0);
        return;
    }
    write_word(h, K(814ffb4), sp + 0x40, 8, args);
    set(h, 8, K(79d8000));
    set(h, 8, read_word(h, K(814ffbc), x[8] + 0x948, 8));
    set(h, 9, K(79d9000));
    write_word(h, K(814ffc4), x[9] + 0xe8, 8, x[8]);
    set(h, 8, K(79d8000));
    set(h, 0, read_word(h, K(814ffcc), x[8] + 0xf70, 8));
    set(h, 8, K(79d9000));
    write_word(h, K(814ffd4), x[8] + 0xf8, 8, x[0]);
    write_word(h, K(814ffd8), sp + 0x58, 8, 0);
    set(h, 1, sp + 0x58);
    call_translate(h, K(814ffe4));
    set(h, 8, read_word(h, K(814ffe4), sp + 0x58, 8));
    compare(h, x[0], 0, 32);
    if ((uint32_t)x[0])
        set(h, 8, 0);
    set(h, 9, K(79d9000));
    write_word(h, K(814fff4), x[9] + 0x100, 8, x[8]);
    set(h, 8, read_word(h, K(814fff8), x[20] + 0xb30, 8));
    set(h, 9, read_word(h, K(814fffc), x[19] + 0xfb0, 8));
    set(h, 9, x[9] + x[8]);
    set(h, 10, K(79d9000));
    write_word(h, K(8150008), x[10] + 0x108, 8, x[9]);
    set(h, 10, K(7a64000));
    write_word(h, K(8150010), x[10] + 0xc70, 8, x[8]);
    set(h, 8, x[9] & ~UINT64_C(0x3fff));
    set(h, 10, K(7a64000));
    write_word(h, K(815001c), x[10] + 0xc78, 8, x[8]);
    set(h, 8, K(79d9000));
    write_word(h, K(8150024), x[8] + 0x110, 8, x[9]);
    h->result->stop = K(8150028);
}

#endif
