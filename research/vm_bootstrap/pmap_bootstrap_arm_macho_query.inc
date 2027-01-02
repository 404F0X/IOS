#ifndef PMAP_BOOTSTRAP_ARM_MACHO_QUERY_INC
#define PMAP_BOOTSTRAP_ARM_MACHO_QUERY_INC

/* Typed Context adaptation of macho_query.c, following every register,
 * flag and SIMD result in the same 21G93 KC. All string/header bytes and
 * the lane-index literal at 7FC6940 belong to the caller's real bus.
 * Success is a C return; the caller owns continuation/result routing.
 * trace_return authenticates the entry LR without replacing signed X30. */

static void arm_macho_scalar_pair(Context *h, U first_pc, U second_pc) {
    U *x = h->state.cpu.x;
    set(h, 4, read_word(h, first_pc, reg(h, 0, first_pc), 1));
    set(h, 0, x[0] + 1);
    set(h, 5, read_word(h, second_pc, reg(h, 1, second_pc), 1));
    set(h, 1, x[1] + 1);
    set(h, 3, x[4] - x[5]);
    compare(h, x[4], x[5], 64); /* SUBS X3,X4,X5 */
    if (h->state.cpu.nzcv & 4)
        compare(h, x[4], 0, 32);
    else
        h->state.cpu.nzcv = 4; /* CCMP W4,#0,#4,EQ */
}

static void arm_macho_reduce(Context *h) {
    U *q = h->state.cpu.q;
    unsigned minimum = 255;
    for (unsigned i = 0; i < 16; ++i) {
        unsigned byte = (unsigned)(q[i / 8] >> (8 * (i % 8))) & 0xff;
        if (byte < minimum)
            minimum = byte;
    }
    q[2] = minimum; /* UMINV B1 clears the rest of V1. */
    q[3] = 0;
    h->state.q_known_mask |= 2;
    set(h, 3, minimum); /* FMOV W3,S1 */
}

static void arm_macho_vector_pair(Context *h, U first_pc, U second_pc) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    load_vector(h, first_pc, reg(h, 0, first_pc), 0);
    set(h, 0, x[0] + 16);
    load_vector(h, second_pc, reg(h, 1, second_pc), 1);
    set(h, 1, x[1] + 16);
    for (unsigned i = 0; i < 2; ++i) {
        U equal = 0;
        for (unsigned j = 0; j < 8; ++j)
            if ((uint8_t)(q[i] >> (j * 8)) == (uint8_t)(q[2 + i] >> (j * 8)))
                equal |= UINT64_C(0xff) << (j * 8);
        q[2 + i] = equal; /* CMEQ V1.16B,V0.16B,V1.16B */
        q[i] &= equal;
    }
    arm_macho_reduce(h);
}

/* strncmp@7FC6950..7FC6ADC: alignment prefix, unaligned second-string
 * page-edge blocks, bounded vectors/overlapping tail, and scalar tail. */
static void arm_macho_compare(Context *h) {
    U *x = h->state.cpu.x;
    U *q = h->state.cpu.q;
    U lr = reg(h, 30, K(7fc6950));
    U prior, bits;
    trace_leaf_enter(h, K(7fc6950), lr);
    set(h, 3, 0); /* EOR X3,X3,X3 does not consume opaque input X3. */
    if (!reg(h, 2, K(7fc6960)))
        goto scalar_done;

scalar_alignment:
    bits = reg(h, 0, K(7fc6964)) & 15;
    h->state.cpu.nzcv = bits ? 0 : 4;
    h->state.cpu.nzcv_known = 1;
    if (!bits)
        goto second_alignment;
    arm_macho_scalar_pair(h, K(7fc696c), K(7fc6970));
    if (h->state.cpu.nzcv & 4)
        goto scalar_done;
    prior = x[2];
    set(h, 2, prior - 1);
    compare(h, prior, 1, 64);
    if (x[2])
        goto scalar_alignment;
scalar_done:
    set(h, 0, x[3]);
    trace_return(h, K(7fc698c), K(7fc6990), lr);
    return;

second_alignment:
    bits = reg(h, 1, K(7fc6994)) & 15;
    h->state.cpu.nzcv = bits ? 0 : 4;
    if (!bits)
        goto bounded_vectors;
    set(h, 7, 0 - x[1]);
    set(h, 7, x[7] & 0xff0);
    h->state.cpu.nzcv = x[7] ? 0 : 4;
    if (!x[7])
        goto page_scalar;
page_limit:
    compare(h, x[2], x[7], 64);
    if (x[2] <= x[7])
        goto bounded_vectors;
    set(h, 6, x[2] - x[7]);
page_vectors:
    arm_macho_vector_pair(h, K(7fc69bc), K(7fc69c0));
    if (!x[3])
        goto vector_difference;
    prior = x[7];
    set(h, 7, prior - 16);
    compare(h, prior, 16, 64);
    if (x[7])
        goto page_vectors;
    set(h, 2, x[6]);
page_scalar:
    arm_macho_scalar_pair(h, K(7fc69e4), K(7fc69e8));
    if (h->state.cpu.nzcv & 4)
        goto scalar_done;
    prior = x[2];
    set(h, 2, prior - 1);
    compare(h, prior, 1, 64);
    if (!x[2])
        goto scalar_done;
    bits = x[0] & 15;
    h->state.cpu.nzcv = bits ? 0 : 4;
    if (bits)
        goto page_scalar;
    set(h, 7, 0xff0);
    goto page_limit;

bounded_vectors:
    prior = x[2];
    set(h, 3, prior - 16);
    compare(h, prior, 16, 64);
    if (!(h->state.cpu.nzcv & 2))
        goto short_scalar;
    set(h, 4, x[0] + x[3]);
    set(h, 5, x[1] + x[3]);
    set(h, 2, x[3]);
bounded_loop:
    arm_macho_vector_pair(h, K(7fc6a30), K(7fc6a34));
    if (!x[3])
        goto vector_difference;
    prior = x[2];
    set(h, 2, prior - 16);
    compare(h, prior, 16, 64);
    if (prior > 16)
        goto bounded_loop;
    set(h, 0, x[4]);
    set(h, 1, x[5]);
    arm_macho_vector_pair(h, K(7fc6a5c), K(7fc6a60));
    if (!x[3])
        goto vector_difference;
    set(h, 0, 0); /* EOR X0,X0,X0 */
    trace_return(h, K(7fc6a7c), K(7fc6a80), lr);
    return;

vector_difference:
    q[2] = q[3] = 0;
    for (unsigned i = 0; i < 2; ++i) {
        U positive = 0;
        for (unsigned j = 0; j < 8; ++j)
            if ((uint8_t)(q[i] >> (j * 8)))
                positive |= UINT64_C(0xff) << (j * 8);
        q[i] = positive; /* CMHI V0.16B,V0.16B,V1.16B */
    }
    load_vector(h, K(7fc6a8c), K(7fc6940), 1);
    q[0] |= q[2];
    q[1] |= q[3];
    arm_macho_reduce(h);
    set(h, 3, x[3] - 16);
    set(h, 4, read_word(h, K(7fc6aa0), x[0] + x[3], 1));
    set(h, 5, read_word(h, K(7fc6aa4), x[1] + x[3], 1));
    set(h, 0, x[4] - x[5]); /* SUB, preserving the preceding real NZCV. */
    trace_return(h, K(7fc6aac), K(7fc6ab0), lr);
    return;

short_scalar:
    arm_macho_scalar_pair(h, K(7fc6ab4), K(7fc6ab8));
    if (h->state.cpu.nzcv & 4)
        goto short_done;
    prior = x[2];
    set(h, 2, prior - 1);
    compare(h, prior, 1, 64);
    if (x[2])
        goto short_scalar;
short_done:
    set(h, 0, x[3]);
    trace_return(h, K(7fc6ad4), K(7fc6ad8), lr);
}

/* getsectbynamefromheader_64@85CF034..85CF12C. Fileset/other commands
 * advance by their actual cmdsize. LC_SEGMENT_64 and MH_OBJECT matching
 * use the same real strncmp above, including its exact SIMD clobbers. */
static void arm_macho_section(Context *h) {
    U *x = h->state.cpu.x;
    U lr = reg(h, 30, K(85cf034));
    set(h, 30, cpu_action(h, 17, K(85cf034), UINT64_C(0xd503237f)));
    h->state.cpu.sp -= 0x50;
    U sp = h->state.cpu.sp;
    const unsigned pairs[] = {26, 24, 22, 20, 29};
    for (unsigned i = 0; i < 5; ++i) {
        unsigned first = pairs[i];
        unsigned second = i == 4 ? 30 : first - 1;
        save_caller(h, K(85cf038) + i * 4, sp + i * 16, first);
        save_caller(h, K(85cf038) + i * 4, sp + i * 16 + 8, second);
    }
    set(h, 29, sp + 0x40);
    set(h, 8, read_word(h, K(85cf050), reg(h, 0, K(85cf050)) + 0x10, 4));
    if (!x[8])
        goto not_found;
    set(h, 19, reg(h, 2, K(85cf058)));
    set(h, 20, reg(h, 1, K(85cf05c)));
    set(h, 21, x[0]);
    set(h, 23, 0);
    set(h, 24, x[0] + 0x20);
    goto command;
next_command:
    set(h, 8, read_word(h, K(85cf070), x[24] + 4, 4));
    set(h, 24, x[24] + x[8]);
    set(h, 23, x[23] + 1);
    set(h, 8, read_word(h, K(85cf07c), x[21] + 0x10, 4));
    compare(h, x[23], x[8], 64);
    if (x[23] >= x[8])
        goto not_found;
command:
    set(h, 8, read_word(h, K(85cf088), x[24], 4));
    compare(h, x[8], 0x19, 32);
    if (!(h->state.cpu.nzcv & 4))
        goto next_command;
    set(h, 0, x[24] + 8);
    set(h, 1, x[20]);
    set(h, 2, 16);
    set(h, 30, K(85cf0a4));
    arm_macho_compare(h);
    if ((uint32_t)x[0]) {
        set(h, 8, read_word(h, K(85cf0a8), x[21] + 0xc, 4));
        compare(h, x[8], 1, 32);
        if (!(h->state.cpu.nzcv & 4))
            goto next_command;
    }
    set(h, 8, read_word(h, K(85cf0b4), x[24] + 0x40, 4));
    if (!x[8])
        goto next_command;
    set(h, 25, 0);
    set(h, 22, x[24] + 0x48);
    goto record;
next_record:
    set(h, 22, x[22] + 0x50);
    set(h, 25, x[25] + 1);
    set(h, 8, read_word(h, K(85cf0d0), x[24] + 0x40, 4));
    compare(h, x[25], x[8], 64);
    if (x[25] >= x[8])
        goto next_command;
record:
    set(h, 0, x[22]);
    set(h, 1, x[19]);
    set(h, 2, 16);
    set(h, 30, K(85cf0ec));
    arm_macho_compare(h);
    if ((uint32_t)x[0])
        goto next_record;
    set(h, 0, x[22] + 0x10);
    set(h, 1, x[20]);
    set(h, 2, 16);
    set(h, 30, K(85cf100));
    arm_macho_compare(h);
    if ((uint32_t)x[0])
        goto next_record;
    if (!x[22])
        goto next_command;
    goto found;
not_found:
    set(h, 22, 0);
found:
    set(h, 0, x[22]);
    restore_caller(h, K(85cf114), sp + 0x40, 29);
    restore_caller(h, K(85cf114), sp + 0x48, 30);
    for (unsigned i = 0; i < 4; ++i) {
        unsigned first = 20 + i * 2;
        U offset = 0x30 - i * 0x10;
        restore_caller(h, K(85cf118) + i * 4, sp + offset, first);
        restore_caller(h, K(85cf118) + i * 4, sp + offset + 8, first - 1);
    }
    h->state.cpu.sp += 0x50;
    U next = cpu_action(h, 18, K(85cf128), UINT64_C(0xd65f0fff));
    if (next != lr)
        stop(h, 4, next, next, 0);
}

#endif
