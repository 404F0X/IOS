#ifndef PMAP_BOOTSTRAP_ARM_DEBUG_INC
#define PMAP_BOOTSTRAP_ARM_DEBUG_INC

/* Explicit memcpy component ABI. The driver carries only the independently
 * produced RAM/tags back to its suspended AP actor, preserving that actor's
 * original SP, signed LR, register origins, SIMD and architecture bank. */
static void arm_debug_copy(Context *h) {
    U caller = reg(h, 30, K(7fc0a50));
    copy_short(h, caller);
    h->result->stop = caller;
    h->result->returned = 1;
}

/* Re-enter only the two actual dependency LDRs at 81510E0/81510E4 before
 * the previously blocked LDR at 81510E8. The 44 earlier tail words stay saved. */
static void arm_debug_images(Context *h) {
    U *x = h->state.cpu.x;
    arm_vm_tail_image(h, 0);
    arm_vm_tail_image(h, 1);
    set(h, 8, 0x1ffffff); /* 8151280 */
    set(h, 9, read_word(h, K(8151284), h->state.cpu.sp + 0x38, 8));
    set(h, 21, x[9] + x[8]);
    set(h, 20, x[21] & ~UINT64_C(0x1ffffff));
    set(h, 0, x[20]);
    set(h, 30, K(8151298));
    h->result->stop = K(8141acc);
}

#endif
