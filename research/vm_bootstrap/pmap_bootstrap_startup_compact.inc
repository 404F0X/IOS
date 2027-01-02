#ifndef PMAP_BOOTSTRAP_STARTUP_COMPACT_INC
#define PMAP_BOOTSTRAP_STARTUP_COMPACT_INC

/* compact_id_get_locked, 21G93 7FFD9F0..7FFDB60; public
 * osfmk/kern/compact_id.c:140..178. The caller already selected the early
 * startup path and supplies the actual table, limit and value in X0..X2.
 * No allocator result or bitmap contents are supplied by this component. */
static void startup_compact_id(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(7ffd9f0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x70;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned first = 26 - 2 * i;
        save_caller(h, K(7ffd9f8) + 4 * i, sp + 0x20 + 16 * i, first);
        save_caller(h, K(7ffd9f8) + 4 * i, sp + 0x28 + 16 * i, first - 1);
    }
    save_caller(h, K(7ffda08), sp + 0x60, 29);
    save_caller(h, K(7ffda08), sp + 0x68, 30);
    set(h, 29, sp + 0x60);
    set(h, 20, reg(h, 0, K(7ffda10)));
    set(h, 8, read_word(h, K(7ffda14), x[0] + 0xe0, 4));
    set(h, 9, (uint32_t)x[8] >> 21);
    if (x[9])
        goto compact_failure;
    set(h, 19, reg(h, 2, K(7ffda20)));
    set(h, 21, reg(h, 1, K(7ffda24)));
    set(h, 8, (uint32_t)x[8] | UINT32_C(0x3ff));
    unsigned leading = 0;
    for (U bit = UINT64_C(1) << 31; bit && !(x[8] & bit); bit >>= 1)
        ++leading;
    set(h, 8, leading);
    set(h, 22, 22);
    set(h, 23, 11);
    set(h, 24, 512);
    set(h, 25, 15);
    set(h, 1, (uint32_t)(x[22] - x[8]));
    compare(h, x[1], 11, 32);
    set(h, 8, (h->state.cpu.nzcv & 2) && !(h->state.cpu.nzcv & 4) ? x[1] : x[23]);
    set(h, 10, (uint32_t)(x[8] + 1));
    for (;;) {
        set(h, 9, x[20] + (x[1] << 3));
        set(h, 8, read_word(h, K(7ffda94), x[9], 8));
        if (!x[8]) {
            /* Actual MOV/BL setup of compact_id_table_grow; retain its
             * active caller frame and stop at the unimplemented callee. */
            set(h, 0, x[20]);
            set(h, 30, K(7ffda4c));
            stop(h, 4, K(7ffdb60), K(7ffdb60), 0);
        }
        set(h, 12, 0);
        set(h, 9, read_word(h, K(7ffdaa0), x[9] + 0x60, 8));
        set(h, 11, (uint32_t)((uint32_t)x[24] << (x[1] & 31)));
        set(h, 13, (uint32_t)(x[11] - 1));
        set(h, 13, (uint32_t)x[13] >> 6);
        compare(h, x[1], 0, 64);
        if (h->state.cpu.nzcv & 4)
            set(h, 13, x[25]);
        set(h, 13, x[13] << 6);
        set(h, 13, x[13] + 0x40);
        set(h, 14, x[9]);
        for (;;) {
            set(h, 15, read_word(h, K(7ffdac4), x[14], 8));
            if (x[15]) {
                U reversed = 0, source = x[15];
                for (unsigned bit = 0; bit < 64; ++bit) {
                    reversed = (reversed << 1) | (source & 1);
                    source >>= 1;
                }
                set(h, 13, reversed); /* RBIT X13,X15 */
                leading = 0;
                for (U bit = UINT64_C(1) << 63; bit && !(x[13] & bit); bit >>= 1)
                    ++leading;
                set(h, 13, leading); /* CLZ X13,X13 */
                set(h, 12, (uint32_t)(x[12] | x[13]));
                if (!((uint32_t)x[12] >> 31))
                    goto compact_found;
                break;
            }
            set(h, 12, x[12] + 0x40);
            set(h, 14, x[14] + 8);
            compare(h, x[13], x[12], 64);
            if (h->state.cpu.nzcv & 4)
                break;
        }
        set(h, 1, x[1] + 1);
        compare(h, x[10], x[1], 32);
        if (h->state.cpu.nzcv & 4)
            goto compact_failure;
    }

compact_found:
    compare(h, x[1], 0, 64);
    set(h, 10, h->state.cpu.nzcv & 4 ? 0 : (uint32_t)x[11]);
    set(h, 0, (uint32_t)(x[12] + x[10]));
    compare(h, x[0], x[21], 32);
    if ((h->state.cpu.nzcv & 2) && !(h->state.cpu.nzcv & 4))
        goto compact_failure;
    set(h, 10, read_word(h, K(7ffdaf4), x[20] + 0xdc, 4));
    set(h, 10, (uint32_t)(x[10] + 1));
    set(h, 11, (uint32_t)(x[0] + 1));
    write_word(h, K(7ffdb00), x[20] + 0xdc, 4, x[10]);
    write_word(h, K(7ffdb00), x[20] + 0xe0, 4, x[11]);
    set(h, 10, 1);
    set(h, 10, x[10] << (x[12] & 63));
    set(h, 11, x[12] >> 3);
    set(h, 11, x[11] & UINT64_C(0x1ffffff8));
    set(h, 12, read_word(h, K(7ffdb14), x[9] + x[11], 8));
    set(h, 10, x[12] & ~x[10]);
    write_word(h, K(7ffdb1c), x[9] + x[11], 8, x[10]);
    write_word(h, K(7ffdb20), x[8] + ((U)(uint32_t)x[0] << 3), 8, x[19]);
    restore_caller(h, K(7ffdb24), sp + 0x60, 29);
    restore_caller(h, K(7ffdb24), sp + 0x68, 30);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned first = 20 + 2 * i;
        restore_caller(h, K(7ffdb28) + 4 * i, sp + 0x50 - 16 * i, first);
        restore_caller(h, K(7ffdb28) + 4 * i, sp + 0x58 - 16 * i, first - 1);
    }
    h->state.cpu.sp += 0x70;
    U next = cpu_action(h, 18, K(7ffdb3c), UINT64_C(0xd65f0fff));
    if (next != K(802b660))
        stop(h, 4, next, next, 0);
    return;

compact_failure:
    /* Real panic setup 7FFDB40..5C, not a successful allocation return. */
    set(h, 8, 0xb2);
    set(h, 9, K(70471e1));
    write_word(h, K(7ffdb4c), h->state.cpu.sp + 8, 8, x[9]);
    write_word(h, K(7ffdb4c), h->state.cpu.sp + 0x10, 8, x[8]);
    write_word(h, K(7ffdb50), h->state.cpu.sp, 8, reg(h, 20, K(7ffdb50)));
    set(h, 0, K(70471ba));
    set(h, 30, K(7ffdb60));
    stop(h, 4, K(872d078), K(872d078), 0);
}

#endif
