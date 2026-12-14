/* Normal one-page CPU allocation, using the existing live-state algorithms. */
#include "sptm_cpu_page_allocate.h"
#include "sptm_boot_restrict.h"
#include "sptm_permissions_tlb.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, caller_return, caller_known;
    sptm_boot_allocate_state initial, state;
    sptm_boot_allocate_result *result;
    jmp_buf fault;
} Context;
#define S(x) (h->base + UINT64_C(0x##x))
#define CALLEE_MASK UINT64_C(0x7ff80000)
_Static_assert(sizeof(sptm_boot_allocate_state) == sizeof(sptm_boot_restrict_state), "state layout");
_Static_assert(sizeof(sptm_boot_allocate_state) == sizeof(sptm_tlb_dispatch_state), "state layout");

static void halt(Context *h, unsigned status, U pc, U missing, U width) {
    h->result->status = status;
    h->result->stop = pc;
    h->result->missing = missing;
    h->result->width = width;
    h->result->returned = 0;
    longjmp(h->fault, 1);
}
static U reg(Context *h, U pc, unsigned n) {
    if (n == 31) {
        if (!h->state.sp_known) halt(h, 5, pc, n, 0);
        return h->state.sp;
    }
    if (!(h->state.known_mask & (UINT64_C(1) << n))) halt(h, 5, pc, n, 0);
    return h->state.x[n];
}
static void set(Context *h, unsigned n, U value) {
    h->state.x[n] = value;
    h->state.known_mask |= UINT64_C(1) << n;
}
static U read_word(Context *h, U pc, U address) {
    U value = 0;
    if (!h->bus->read || !h->bus->read(h->bus->opaque, pc, address, 8, &value))
        halt(h, 1, pc, address, 8);
    h->result->reads++;
    return value;
}
static void load_pair(Context *h, U pc, U offset, unsigned a, unsigned b) {
    U local = reg(h, pc, 31);
    U first = read_word(h, pc, local + offset);
    U second = read_word(h, pc, local + offset + 8);
    set(h, a, first);
    set(h, b, second);
}
static U action(Context *h, unsigned kind, U pc, U word, U operand, U modifier) {
    U value = modifier;
    h->result->actions++;
    if (!h->bus->action || !h->bus->action(h->bus->opaque, kind, pc, operand, &value))
        halt(h, 3, pc, word, 0);
    return value;
}
static void barrier(Context *h, U pc, U word) {
    (void)action(h, 11, pc, word, word, 0);
}
static void authenticated_return(Context *h, U pc, U expected) {
    U next = action(h, 18, pc, UINT64_C(0xd65f0fff), reg(h, pc, 30), reg(h, pc, 31));
    if (next != expected) halt(h, 4, next, next, 0);
}
static void nested_result(Context *h, U reads, U writes, U actions,
                          unsigned status, U stop, U missing, U width,
                          const service_table_call *pending) {
    h->result->reads += reads;
    h->result->writes += writes;
    h->result->actions += actions;
    h->result->pending = *pending;
    if (status) halt(h, status, stop, missing, width);
}
static int pending_is(Context *h, const service_table_call *p, U pc, U target,
                       U ret, unsigned mask) {
    if (p->pc != pc || p->target != target || p->return_pc != ret ||
        p->defined_argument_mask != mask || h->state.x[30] != ret)
        return 0;
    for (unsigned n = 0; n < 8; n++)
        if ((mask & (1U << n)) && p->arguments[n] != h->state.x[n]) return 0;
    return 1;
}

static void restrict_page(Context *h) {
    sptm_boot_restrict_state input, out;
    sptm_boot_restrict_result result;
    memcpy(&input, &h->state, sizeof(input));
    vm_sptm_boot_restrict_state_at_reference(h->bus, h->base, S(8789c), &input,
        S(87530), 8, 0, 0, &result, &out);
    memcpy(&h->state, &out, sizeof(out));
    /* This is the real pending BL87944, rather than a service success. */
    int join = result.status == 4 && result.stop == S(86c4c) &&
        pending_is(h, &result.pending, S(87944), S(86c4c), S(87948), 15);
    if (!join) {
        nested_result(h, result.reads, result.writes, result.actions,
            result.status, result.stop, result.missing, result.width, &result.pending);
        if (!result.returned || result.stop != S(87530))
            halt(h, 4, result.stop, result.stop, 0);
        return;
    }
    h->result->reads += result.reads;
    h->result->writes += result.writes;
    h->result->actions += result.actions;
    memset(&h->result->pending, 0, sizeof(h->result->pending));
    sptm_tlb_dispatch_state dispatch_in, dispatch_out;
    sptm_tlb_dispatch_result dispatch;
    memcpy(&dispatch_in, &h->state, sizeof(dispatch_in));
    vm_sptm_tlb_dispatch_state_at_reference(h->bus, h->base, S(86c4c), &dispatch_in,
        S(87948), 8, 0, 0, &dispatch, &dispatch_out);
    memcpy(&h->state, &dispatch_out, sizeof(dispatch_out));
    nested_result(h, dispatch.reads, dispatch.writes, dispatch.actions, dispatch.status,
        dispatch.stop, dispatch.missing, dispatch.width, &dispatch.pending);
    if (!dispatch.returned || dispatch.stop != S(87948))
        halt(h, 4, dispatch.stop, dispatch.stop, 0);

    /* Actual87948 branches to87994 in the still-live restrict frame. */
    barrier(h, S(87994), UINT64_C(0xd5033b9f));
    barrier(h, S(87998), UINT64_C(0xd5033fdf));
    load_pair(h, S(8799c), 0x50, 29, 30);
    load_pair(h, S(879a0), 0x40, 20, 19);
    load_pair(h, S(879a4), 0x30, 22, 21);
    load_pair(h, S(879a8), 0x20, 24, 23);
    h->state.sp += 0x60;
    const U restored = (UINT64_C(0x3f) << 19) | (UINT64_C(3) << 29);
    h->state.known_mask = (h->state.known_mask & ~restored) | (input.known_mask & restored);
    authenticated_return(h, S(879b0), S(87530));
}

static void permit_page(Context *h) {
    sptm_permissions_tlb_state input, out;
    sptm_permissions_tlb_result result;
    memcpy(&input, &h->state, sizeof(input));
    vm_sptm_permissions_tlb_state_at_reference(h->bus, h->base, S(877a8), &input,
        S(8767c), 8, 0, 0, &result, &out);
    memcpy(&h->state, &out, sizeof(out));
    /* Existing composition ends after the dispatcher actually RETABs. */
    int post = result.status == 4 && result.stop == S(87840) &&
        result.dispatch.returned && result.dispatch.stop == S(87840);
    nested_result(h, result.reads, result.writes, result.actions, post ? 0 : result.status,
        result.stop, result.missing, result.width, &result.pending);
    if (!post) halt(h, 4, result.stop, result.stop, 0);
    barrier(h, S(87840), UINT64_C(0xd5033b9f));
    barrier(h, S(87844), UINT64_C(0xd5033fdf));
    load_pair(h, S(87848), 0x20, 29, 30);
    load_pair(h, S(8784c), 0x10, 20, 19);
    h->state.sp += 0x30;
    const U restored = (UINT64_C(3) << 19) | (UINT64_C(3) << 29);
    h->state.known_mask = (h->state.known_mask & ~restored) | (input.known_mask & restored);
    authenticated_return(h, S(87854), S(8767c));
}

static void allocation_tail(Context *h) {
    /* Both actual helper returns reach87530 (8767C is a B87530). */
    set(h, 21, (uint32_t)(reg(h, S(87530), 21) + 1));
    U a = (uint32_t)reg(h, S(87534), 21);
    U b = (uint32_t)reg(h, S(87534), 23);
    U v = (uint32_t)(a - b);
    h->state.nzcv = (v >> 31 ? 8 : 0) | (!v ? 4 : 0) | (a >= b ? 2 : 0) |
        ((((a ^ b) & (a ^ v)) >> 31) & 1);
    h->state.nzcv_known = 1;
    if (a < b) halt(h, 4, S(87538), S(87538), 0);
    set(h, 9, read_word(h, S(876dc), reg(h, S(876dc), 31) + 0x18));
    set(h, 8, read_word(h, S(876e4), S(5bb40)));
    set(h, 0, reg(h, S(876e8), 8) + (reg(h, S(876e8), 9) << 14));
    h->result->value = h->result->physical = h->state.x[0];
    for (unsigned i = 0; i < 6; i++) {
        unsigned first = i ? 18 + 2 * i : 29;
        unsigned second = i ? first - 1 : 30;
        load_pair(h, S(876ec) + 4 * i, 0x70 - 16 * i, first, second);
        U restored = (UINT64_C(1) << first) | (UINT64_C(1) << second);
        h->state.known_mask = (h->state.known_mask & ~restored) |
            (h->caller_known & restored);
    }
    h->state.sp += 0x80;
    h->state.known_mask = UINT64_C(0x301) | (h->caller_known & CALLEE_MASK);
    authenticated_return(h, S(87708), h->caller_return);
    h->result->returned = 1;
    h->result->stop = h->caller_return;
    h->result->missing = h->result->width = 0;
    h->result->status = 0;
    memset(&h->result->pending, 0, sizeof(h->result->pending));
}

/* All state/result storage lives in the outer caller. On longjmp this
 * function returns immediately without reading any changed local object. */
static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    (void)reg(h, S(87334), 31);
    for (unsigned i = 0; i < 3; i++) (void)reg(h, S(87334), i);
    (void)reg(h, S(87334), 30);
    U kind = (uint32_t)h->initial.x[0];
    /* Kind0x23 follows the actual descriptor-selected permission path:
     * bit35 of87504..87510's mask is zero, so87678 calls877A8 using
     * the byte read at5BB57+0x23*0x38. No kind-specific initializer runs. */
    if ((kind != 1 && kind != 2 && kind != 0x22 && kind != 0x23) ||
        (uint32_t)h->initial.x[1] != 1 || (uint32_t)h->initial.x[2] != 2)
        halt(h, 4, S(87334), S(87334), 0);
    vm_sptm_boot_allocate_state_at_reference(h->bus, h->base, S(87334),
        h->initial.x, h->initial.sp, h->caller_return, 8, 0, 0,
        h->result, &h->state);
    if (!h->result->status && h->result->returned) {
        h->state.known_mask &= ~CALLEE_MASK | h->caller_known;
        return;
    }
    if (h->result->status != 4) return;
    service_table_call call = h->result->pending;
    int restrict_call = h->result->stop == S(8789c) &&
        pending_is(h, &call, S(8752c), S(8789c), S(87530), 3);
    int permit_call = h->result->stop == S(877a8) &&
        pending_is(h, &call, S(87678), S(877a8), S(8767c), 3);
    if (!restrict_call && !permit_call) return;
    /* Consume an actual deferred BL by executing its callee, not by invoking
     * a successful service callback. The saved private allocator frame stays. */
    memset(&h->result->pending, 0, sizeof(h->result->pending));
    if (restrict_call) restrict_page(h); else permit_page(h);
    allocation_tail(h);
}

int vm_sptm_cpu_page_allocate(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_boot_allocate_result *result,
    sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (!input || !bus) {
        if (input) *out = *input; else memset(out, 0, sizeof(*out));
        result->status = 4;
        result->stop = result->missing = base + UINT64_C(0x87334);
        return 4;
    }
    Context context = {.bus = bus, .base = base, .caller_return = input->x[30],
        .caller_known = input->known_mask, .initial = *input, .state = *input,
        .result = result};
    execute(&context);
    *out = context.state;
    return (int)result->status;
}
