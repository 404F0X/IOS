/* Ordinary T8132 SPTM main74F94 -> setup6B884 -> pending GENTER6B8AC.
 * Words below are bound to sptm.t8132.release.im4p.payload, fileoff=PC-4000.
 * No guarded-world transition, return, or architectural success is supplied.
 */
#include "sptm_gxf_setup.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_gxf_setup_result *result;
    sptm_boot_allocate_state state;
    U base, boundary;
    jmp_buf fault;
} H;

#define S(x) (h->base + UINT64_C(0x##x))

static void halt(H *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    longjmp(h->fault, 1);
}

static void at(H *h, U pc) {
    if (h->boundary && h->boundary == pc)
        halt(h, 0, pc, 0, 0);
}

static U reg(H *h, U pc, unsigned index) {
    if (!(h->state.known_mask >> index & 1))
        halt(h, 5, pc, index, 8);
    return h->state.x[index];
}

static void set(H *h, unsigned index, U value) {
    h->state.x[index] = value;
    h->state.known_mask |= UINT64_C(1) << index;
}

static void action(H *h, unsigned kind, U pc, U word, U operand) {
    U value = 0;
    h->result->actions++; /* Same attempted-action count as SPRR setup. */
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, pc, operand, &value))
        halt(h, 3, pc, word, 0);
}

static void msr(H *h, U pc, U word) {
    at(h, pc);
    action(h, 13, pc, word, reg(h, pc, 1));
}

static void setup(H *h) {
    at(h, S(6b884));
    set(h, 1, 1); /* D2800021 MOV X1,#1 */
    msr(h, S(6b888), UINT64_C(0xd51ef141)); /* GXF_CONFIG_EL1 */

    at(h, S(6b88c));
    set(h, 1, (S(6b88c) & ~UINT64_C(0xfff)) + 0x7000); /* F0000021 ADRP */
    at(h, S(6b890));
    set(h, 1, reg(h, S(6b890), 1) + 0x844); /* 91211021 ADD; nominal S+72844 */
    msr(h, S(6b894), UINT64_C(0xd51ef841)); /* GXF_ABORT_EL1 */

    at(h, S(6b898));
    set(h, 1, S(6b898) & ~UINT64_C(0xfff)); /* 90000001 ADRP */
    at(h, S(6b89c));
    set(h, 1, reg(h, S(6b89c), 1) + 0x838); /* 9120E021 ADD; nominal S+6B838 */
    msr(h, S(6b8a0), UINT64_C(0xd51ef821)); /* GXF_ENTER_EL1 */

    at(h, S(6b8a4));
    action(h, 11, S(6b8a4), UINT64_C(0xd5033fdf), UINT64_C(0xd5033fdf));
    at(h, S(6b8a8));
    if (!h->state.sp_known)
        halt(h, 5, S(6b8a8), 31, 8);
    set(h, 1, h->state.sp); /* 910003E1 MOV X1,SP */

    at(h, S(6b8ac));
    /* Firmware bytes 20 14 20 00 are the little-endian word 00201420.
     * Pending ABI: arguments[0..3] = raw X0, raw X1, raw LR, word;
     * mask bits 0..2 preserve their knownness; bit3 is the known word.
     * return_pc is the unexecuted instruction's fall-through PC. target
     * identifies GENTER itself, not an assumed successful guarded entry.
     * Saving an opaque argument does not consume it as a known integer. */
    h->result->pending = (service_table_call){
        .pc = S(6b8ac), .target = S(6b8ac), .return_pc = S(6b8b0),
        .arguments = {h->state.x[0], h->state.x[1], h->state.x[30], UINT64_C(0x00201420)},
        .defined_argument_mask = UINT64_C(8) |
            (h->state.known_mask & 3) | ((h->state.known_mask >> 28) & 4)
    };
    halt(h, 4, S(6b8ac), UINT64_C(0x00201420), 0);
}

/* Keep the mutable context in execute's caller so a strict longjmp retains
 * defined C11 state, including partially produced values and Bus effects. */
static void execute(H *h, U entry, unsigned input_present) {
    if (setjmp(h->fault)) return;
    if (!input_present || (entry != S(74f94) && entry != S(6b884)))
        halt(h, 4, entry, entry, 0);
    if (entry == S(74f94)) {
        at(h, S(74f94));
        set(h, 19, S(9c030));
        at(h, S(74f98));
        at(h, S(74f9c));
        set(h, 0, reg(h, S(74f9c), 19));
        at(h, S(74fa0));
        set(h, 30, S(74fa4));
    }
    setup(h);
}

int vm_sptm_gxf_setup_state_at_reference(
    const mapper_bus *bus, U image_base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_gxf_setup_result *result, sptm_boot_allocate_state *output) {
    if (!result)
        return 4;
    H storage = {.bus = bus, .result = result, .base = image_base, .boundary = boundary};
    H *h = &storage;
    if (input)
        h->state = *input;
    memset(result, 0, sizeof(*result));
    execute(h, entry, input != NULL);
    result->value = h->state.x[0];
    if (output)
        *output = h->state;
    return (int)result->status;
}
