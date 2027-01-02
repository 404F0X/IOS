/* Finite ARMv7-M basic-frame architecture model; no device control bank. */
#include <stdint.h>

/* r0-r3,r12,lr,pc,xpsr,sp input. Caller accepts IRQ after the waiting WFI. */
uint32_t avd_irq_stack(const uint32_t *r, uint32_t stkalign, uint32_t *frame) {
    uint32_t reserve = 32;
    uint32_t aligned = stkalign && ((r[8] % 8) != 0);
    if (aligned) reserve += 4;
    for (unsigned i = 0; i < 8; ++i) frame[i] = r[i];
    frame[6] = r[6] + 2;
    frame[7] = (r[7] & ~UINT32_C(0x200)) | (aligned ? 0x200 : 0);
    return r[8] - reserve;
}

uint32_t avd_irq_unstack(uint32_t frame_sp, const uint32_t *frame, uint32_t *r) {
    for (unsigned i = 0; i < 8; ++i) r[i] = frame[i];
    r[7] &= ~UINT32_C(0x200);
    r[8] = frame_sp + 32;
    if (frame[7] & 0x200) r[8] += 4;
    return r[8];
}
