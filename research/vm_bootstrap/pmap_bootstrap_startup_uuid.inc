#ifndef PMAP_BOOTSTRAP_STARTUP_UUID_INC
#define PMAP_BOOTSTRAP_STARTUP_UUID_INC

/* panic_init's real LC_UUID walk, then uuid_unparse_upper's variadic-call
 * preparation. Both frames remain live at snprintf@8497994. The original
 * caller's unknown FP is spilled with its type/origin, never consumed as a
 * pointer or replaced with a known constant. No formatting result is supplied.
 */
static void startup_uuid(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(872ceb0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x70;
    U panic_sp = h->state.cpu.sp;
    save_caller(h, K(872ceb8), panic_sp + 0x60, 29);
    save_caller(h, K(872ceb8), panic_sp + 0x68, 30);
    set(h, 29, panic_sp + 0x60);
    set(h, 8, K(ab4d000));
    set(h, 8, read_word(h, K(872cec8), x[8], 8));
    write_word(h, K(872cecc), x[29] - 8, 8, x[8]);
    set(h, 9, K(700c000));
    set(h, 8, read_word(h, K(872ced8), x[9] + 0x10, 4));
    if (!x[8]) {
        h->result->stop = K(872cf1c);
        return;
    }
    set(h, 9, x[9] + 0x20);
    for (;;) {
        set(h, 10, read_word(h, K(872cee4), x[9], 4));
        compare(h, x[10], 0x1b, 32);
        if ((uint32_t)x[10] == 0x1b)
            break;
        set(h, 10, read_word(h, K(872cef0), x[9] + 4, 4));
        set(h, 9, x[10] + x[9]);
        U remaining = x[8];
        set(h, 8, remaining - 1);
        compare(h, remaining, 1, 64);
        if (!x[8]) {
            h->result->stop = K(872cf1c);
            return;
        }
    }
    set(h, 0, x[9] + 8);
    set(h, 8, K(ab56000));
    write_word(h, K(872cf0c), x[8] + 0xb10, 8, x[0]);
    set(h, 1, K(ab9a308));
    set(h, 30, K(872cf1c));

    /* Actual BL@872CF18 has entered uuid_unparse_upper. Apple arm64's
     * variadic ABI puts all sixteen zero-extended byte values on the stack. */
    set(h, 30, cpu_action(h, 17, K(85cb5d0), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x90;
    U uuid_sp = h->state.cpu.sp;
    save_caller(h, K(85cb5d8), uuid_sp + 0x80, 29);
    save_caller(h, K(85cb5d8), uuid_sp + 0x88, 30);
    set(h, 29, uuid_sp + 0x80);
    static const unsigned byte_registers[] = {
        8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 2, 3, 4, 5, 6, 0
    };
    for (unsigned i = 0; i < 16; ++i) {
        U pointer = reg(h, 0, K(85cb5e0) + 4 * i);
        set(h, byte_registers[i],
            read_word(h, K(85cb5e0) + 4 * i, pointer + i, 1));
    }
    static const unsigned pairs[][2] = {
        {6, 0}, {4, 5}, {2, 3}, {16, 17}, {14, 15}, {12, 13}
    };
    for (unsigned i = 0; i < 6; ++i) {
        U pc = K(85cb620) + 4 * i;
        U address = uuid_sp + 0x70 - 0x10 * i;
        write_word(h, pc, address, 8, reg(h, pairs[i][0], pc));
        write_word(h, pc, address + 8, 8, reg(h, pairs[i][1], pc));
    }
    set(h, 2, K(70a2108));
    write_word(h, K(85cb640), uuid_sp + 0x10, 8, x[10]);
    write_word(h, K(85cb640), uuid_sp + 0x18, 8, x[11]);
    write_word(h, K(85cb644), uuid_sp, 8, x[8]);
    write_word(h, K(85cb644), uuid_sp + 8, 8, x[9]);
    set(h, 0, x[1]);
    set(h, 1, 0x25);
    set(h, 30, K(85cb654));
    h->result->stop = K(8497994);
}

#endif
