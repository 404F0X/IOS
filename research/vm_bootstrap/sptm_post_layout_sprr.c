/* Actual SPTM post-layout SPRR setup, 6B7AC..6B838; firmware file offsets
 * are instruction offsets minus 0x4000. All architectural effects are
 * explicit bus actions on the caller's existing CPU/software bank. */
#include "sptm_post_layout_sprr.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_post_layout_sprr_result *result;
    sptm_boot_allocate_state state;
    U base, boundary, x0_produced;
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
    if (h->boundary && pc == h->boundary)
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

/* MOVK defines only its selected halfword. Track the group's produced
 * bits until X0 is entirely known, without consuming unknown input bits. */
static void movk(H *h, U pc, unsigned halfword, unsigned shift) {
    at(h, pc);
    U mask = UINT64_C(0xffff) << shift;
    h->state.x[0] = (h->state.x[0] & ~mask) | ((U)halfword << shift);
    h->x0_produced |= mask;
    if (h->x0_produced == UINT64_MAX)
        h->state.known_mask |= 1;
}

static U action(H *h, unsigned kind, U pc, U word, U operand) {
    U value = 0;
    h->result->actions++;
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, pc, operand, &value))
        halt(h, 3, pc, word, 0);
    return value;
}

static void msr(H *h, U pc, U word) {
    at(h, pc);
    (void)action(h, SPTM_POST_LAYOUT_SPRR_MSR, pc, word, reg(h, pc, 0));
}

static void barrier(H *h, U pc, U word) {
    at(h, pc);
    (void)action(h, SPTM_POST_LAYOUT_SPRR_BARRIER, pc, word, word);
}

static void tlbi(H *h, U pc, U word) {
    at(h, pc);
    (void)action(h, SPTM_POST_LAYOUT_SPRR_TLBI, pc, word, word);
}

static void compare(H *h, U a, U b) {
    U difference = a - b;
    h->state.nzcv = (difference >> 63 ? 8 : 0) | (!difference ? 4 : 0) |
                    (a >= b ? 2 : 0) | (((a ^ b) & (a ^ difference)) >> 63);
    h->state.nzcv_known = 1;
}

static void run(H *h) {
    movk(h, S(6b7ac), 0, 48);
    movk(h, S(6b7b0), 0, 32);
    movk(h, S(6b7b4), 0, 16);
    movk(h, S(6b7b8), 1, 0);
    msr(h, S(6b7bc), UINT64_C(0xd51ef100)); /* SPRR_CONFIG_EL1 = 1 */
    tlbi(h, S(6b7c0), UINT64_C(0xd508871f)); /* VMALLE1 */
    barrier(h, S(6b7c4), UINT64_C(0xd503379f)); /* DSB NSH */
    barrier(h, S(6b7c8), UINT64_C(0xd5033fdf)); /* ISB */

    movk(h, S(6b7cc), 0x2020, 48);
    movk(h, S(6b7d0), 0xa52a, 32);
    movk(h, S(6b7d4), 0x302a, 16);
    movk(h, S(6b7d8), 0xfaf5, 0);
    at(h, S(6b7dc));
    set(h, 1, action(h, SPTM_POST_LAYOUT_SPRR_MRS, S(6b7dc),
                     UINT64_C(0xd53ef1c1), UINT64_C(0xd53ef1c1)));
    at(h, S(6b7e0));
    compare(h, reg(h, S(6b7e0), 0), reg(h, S(6b7e0), 1));
    at(h, S(6b7e4));
    if (!(h->state.nzcv & 4))
        halt(h, 4, S(6b7e4), S(6b7e4), 0);

    movk(h, S(6b7e8), 0x2010, 48);
    movk(h, S(6b7ec), 0x0020, 32);
    movk(h, S(6b7f0), 0x3010, 16);
    movk(h, S(6b7f4), 0, 0);
    msr(h, S(6b7f8), UINT64_C(0xd51ef1a0)); /* SPRR_PERM_EL0 */

    movk(h, S(6b7fc), 0, 48);
    movk(h, S(6b800), 0, 32);
    movk(h, S(6b804), 4, 16);
    movk(h, S(6b808), 0x10, 0);
    msr(h, S(6b80c), UINT64_C(0xd51ef320)); /* SPRR_PMPRR_EL1 */

    movk(h, S(6b810), 0, 48);
    movk(h, S(6b814), 0, 32);
    movk(h, S(6b818), 0, 16);
    movk(h, S(6b81c), 0xfb, 0);
    msr(h, S(6b820), UINT64_C(0xd51ef100)); /* SPRR_CONFIG_EL1 = FB */
    barrier(h, S(6b824), UINT64_C(0xd5033fdf)); /* ISB */
    tlbi(h, S(6b828), UINT64_C(0xd508871f)); /* VMALLE1 */
    barrier(h, S(6b82c), UINT64_C(0xd5033f9f)); /* DSB SY */
    barrier(h, S(6b830), UINT64_C(0xd5033fdf)); /* ISB */
    at(h, S(6b834));
    h->result->stop = reg(h, S(6b834), 30); /* Plain RET, no LR rewrite. */
    h->result->returned = 1;
}

int vm_sptm_post_layout_sprr_state_at_reference(
    const mapper_bus *bus, U image_base, U entry,
    const sptm_boot_allocate_state *input, U boundary,
    sptm_post_layout_sprr_result *result, sptm_boot_allocate_state *output) {
    if (!result)
        return 4;
    H storage = {.bus = bus, .result = result, .base = image_base, .boundary = boundary};
    H *h = &storage;
    if (input)
        h->state = *input;
    memset(result, 0, sizeof(*result));
    h->x0_produced = h->state.known_mask & 1 ? UINT64_MAX : 0;
    if (!setjmp(h->fault)) {
        if (!input || (entry != S(74f90) && entry != S(6b7ac)))
            halt(h, 4, entry, entry, 0);
        if (entry == S(74f90)) {
            at(h, entry);
            set(h, 30, S(74f94)); /* Actual BL 6B7AC. */
        }
        run(h);
    }
    result->value = h->state.x[0];
    if (output)
        *output = h->state;
    return (int)result->status;
}
