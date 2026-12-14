#ifndef PMAP_BOOTSTRAP_PMAP_ENTRY_INC
#define PMAP_BOOTSTRAP_PMAP_ENTRY_INC

/* pmap_bootstrap: xnu-10063.141.1/osfmk/arm/pmap/pmap.c:2175..2265,
 * matched to actual 21G93 8141ACC..8141BDC (see pmap_initialize.md).
 * This is the same algorithm entered from the retained CPU6 arm_vm_init
 * image-scan call, rather than a replacement input fixture.
 * The caller's stack, signed return, opaque registers,
 * root globals and already populated compact-ID table remain live inputs. */
static void pmap_bootstrap_entry(Context *h) {
    U *x = h->state.cpu.x;
    set(h, 30, cpu_action(h, 17, K(8141acc), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x70;
    U sp = h->state.cpu.sp;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned first = 26 - 2 * i;
        save_caller(h, K(8141ad4) + 4 * i, sp + 0x20 + 16 * i, first);
        save_caller(h, K(8141ad4) + 4 * i, sp + 0x28 + 16 * i, first - 1);
    }
    save_caller(h, K(8141ae4), sp + 0x60, 29);
    save_caller(h, K(8141ae4), sp + 0x68, 30);
    set(h, 29, sp + 0x60);
    set(h, 19, reg(h, 0, K(8141aec)));
    write_word(h, K(8141af0), sp + 0x10, 8, 0);
    set(h, 8, K(79d1000));
    set(h, 2, read_word(h, K(8141af8), x[8] + 0xc48, 4));
    set(h, 0, K(ab81000));
    set(h, 0, x[0] + 0x948);
    set(h, 1, K(7059000));
    set(h, 1, x[1] + 0x33);
    set(h, 30, K(8141b10));
    startup_lock_group_flags(h);

    set(h, 23, K(ab81000));
    set(h, 23, x[23] + 0x820);
    U pmap = x[23];
    write_word(h, K(8141b18), pmap + 0x98, 2, 0);
    set(h, 8, K(79d9000));
    set(h, 8, read_word(h, K(8141b20), x[8] + 0x100, 8));
    set(h, 9, K(79d9000));
    set(h, 9, read_word(h, K(8141b28), x[9] + 0xf8, 8));
    write_word(h, K(8141b2c), pmap, 8, x[8]);
    write_word(h, K(8141b2c), pmap + 8, 8, x[9]);
    set(h, 8, K(700e000));
    load_vector(h, K(8141b34), x[8] + 0xc50, 0);
    write_word(h, K(8141b38), pmap + 0x10, 8, h->state.cpu.q[0]);
    write_word(h, K(8141b38), pmap + 0x18, 8, h->state.cpu.q[1]);
    set(h, 8, 1);
    write_word(h, K(8141b40), pmap + 0x88, 4, x[8]);
    set(h, 9, 0x101);
    write_word(h, K(8141b48), pmap + 0x94, 2, x[9]);
    write_word(h, K(8141b4c), pmap + 0x92, 1, 0);
    set(h, 9, K(79d8000));
    set(h, 9, x[9] + 0x5b0);
    write_word(h, K(8141b58), pmap + 0x20, 8, x[9]);
    write_word(h, K(8141b5c), pmap + 0x60, 8, 0);
    write_word(h, K(8141b5c), pmap + 0x68, 8, 0);
    write_word(h, K(8141b60), pmap + 0x80, 8, 0);
    write_word(h, K(8141b64), pmap + 0x9a, 1, x[8]);
    write_word(h, K(8141b68), pmap + 0x90, 2, 0);
    set(h, 9, K(79d1000));
    set(h, 9, read_word(h, K(8141b70), x[9] + 0xcc0, 4));
    set(h, 9, (uint32_t)x[9] >> 15);
    set(h, 9, (uint32_t)x[9] & 2);
    set(h, 10, 0x42);
    set(h, 9, (uint32_t)x[9] ^ (uint32_t)x[10]);
    set(h, 10, K(700d000));
    h->state.cpu.q[0] = read_word(h, K(8141b88), x[10] + 0xa10, 8);
    h->state.cpu.q[1] = 0;
    h->state.q_known_mask |= UINT64_C(1);
    write_word(h, K(8141b8c), pmap + 0x30, 8, h->state.cpu.q[0]);
    write_word(h, K(8141b90), pmap + 0x38, 2, 0);
    write_word(h, K(8141b94), pmap + 0x3a, 2, x[9]);
    write_word(h, K(8141b98), pmap + 0x3c, 4, 0);
    set(h, 9, reg(h, 0, K(8141b9c)) + 0x14);
    startup_lock_add(h, K(8141ba0), x[9], 9, x[8]);
    set(h, 9, read_word(h, K(8141ba4), x[0] + 4, 4));
    if ((uint32_t)x[9] >> 31)
        stop(h, 4, K(8141bac), K(8141bac), 0);
    set(h, 8, K(7ad5000));
    set(h, 8, read_word(h, K(8141bc4), x[8] + 0x4b0, 8));
    set(h, 8, read_word(h, K(8141bc8), x[8] + 0x68, 4));
    set(h, 24, K(79d8000));
    write_word(h, K(8141bd0), x[24] + 0x7b4, 4, x[8]);
    set(h, 8, (uint32_t)(x[8] + 63));
    set(h, 8, (uint32_t)x[8] >> 3);
    set(h, 25, (uint32_t)x[8] & UINT32_C(0x1ffffff8));
    h->result->stop = K(8141be0); /* Before the actual pmap_data_bootstrap BL. */
}

#endif
