/* 21G93 XNU register-CPU call, libsptm stub and guarded-entry pre-hook.
 * Public algorithms: machine_routines.c:1147 and arm64/locore.s.
 * Caller register values without a producer remain typed opaque values. */
#include "pmap_bootstrap_dt.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    U stop, missing, width, reads, writes, actions, request, physical;
    unsigned status, request_ready;
} register_cpu_result;
typedef struct {
    const pmap_bootstrap_dt_bus *bus;
    pmap_bootstrap_dt_state *s;
    register_cpu_result *r;
    jmp_buf fault;
} Context;

static void halt(Context *h, unsigned status, U pc, U missing, U size) {
    h->r->status = status;
    h->r->stop = pc;
    h->r->missing = missing;
    h->r->width = size;
    longjmp(h->fault, 1);
}
static void set(Context *h, unsigned j, U v) {
    h->s->cpu.x[j] = v;
    h->s->origin[j] = 0;
    h->s->cpu.known_mask |= UINT64_C(1) << j;
}
static U get(Context *h, unsigned j, U pc) {
    if (h->s->origin[j] || !(h->s->cpu.known_mask >> j & 1))
        halt(h, 5, pc, j, 8);
    return h->s->cpu.x[j];
}
static void store(Context *h, U pc, U a, unsigned n, unsigned j) {
    U value = h->s->cpu.x[j], origin = h->s->origin[j];
    if (!origin && !(h->s->cpu.known_mask >> j & 1))
        halt(h, 5, pc, j, n);
    if (origin && n != 8)
        halt(h, 5, pc, origin, n);
    if (!h->bus->write(h->bus->opaque, pc, a, n, value, origin))
        halt(h, 2, pc, a, n);
    h->r->writes++;
}
static void fetch(Context *h, U pc, U a, unsigned n, unsigned j) {
    U v = 0, origin = 0;
    if (!h->bus->read(h->bus->opaque, pc, a, n, &v, &origin))
        halt(h, 1, pc, a, n);
    h->r->reads++;
    if (origin && n != 8)
        halt(h, 5, pc, origin, n);
    h->s->cpu.x[j] = n == 4 ? (uint32_t)v : v;
    h->s->origin[j] = origin;
    if (origin)
        h->s->cpu.known_mask &= ~(UINT64_C(1) << j);
    else
        h->s->cpu.known_mask |= UINT64_C(1) << j;
}
static void pair(Context *h, U pc, unsigned a, unsigned b) {
    h->s->cpu.sp -= 16;
    store(h, pc, h->s->cpu.sp, 8, a);
    store(h, pc, h->s->cpu.sp + 8, 8, b);
}
static void unpair(Context *h, U pc, unsigned a, unsigned b) {
    fetch(h, pc, h->s->cpu.sp, 8, a);
    fetch(h, pc, h->s->cpu.sp + 8, 8, b);
    h->s->cpu.sp += 16;
}
static U action(Context *h, unsigned kind, U pc, U operand, U modifier) {
    U value = modifier;
    if (!h->bus->action || !h->bus->action(h->bus->opaque, kind, pc, operand, &value))
        halt(h, 3, pc, operand, 0);
    h->r->actions++;
    return value;
}
static void sign_lr(Context *h, U pc) {
    set(h, 30, action(h, 17, pc, get(h, 30, pc), h->s->cpu.sp));
}
/* The original pre-hook preserves X20/X21, updates preemption nesting
 * when TPIDR is nonzero, and checks that GXF is inactive before return. */
static void before_enter(Context *h) {
    sign_lr(h, K(7fc5358));
    pair(h, K(7fc535c), 29, 30);
    set(h, 29, h->s->cpu.sp);
    pair(h, K(7fc5364), 20, 21);
    set(h, 9, action(h, 8, K(7fc5368), UINT64_C(0xd538d089), 0));
    U thread = get(h, 9, K(7fc536c));
    if (thread) {
        fetch(h, K(7fc5370), thread + 0x1a8, 4, 10);
        set(h, 10, (uint32_t)(get(h, 10, K(7fc5374)) + 1));
        store(h, K(7fc5378), thread + 0x1a8, 4, 10);
    }
    set(h, 14, action(h, 29, K(7fc537c), UINT64_C(0xd53ef80e), 0));
    U gxf = get(h, 14, K(7fc5380));
    h->s->cpu.nzcv = gxf == 0 ? 6 : (gxf >> 63 ? 10 : 2);
    h->s->cpu.nzcv_known = 1;
    if (gxf)
        halt(h, 4, K(7fc5384), K(7fc5384), 0);
    unpair(h, K(7fc5388), 20, 21);
    h->s->cpu.sp = get(h, 29, K(7fc538c));
    unpair(h, K(7fc5390), 29, 30);
    U actual = action(h, 18, K(7fc5394), get(h, 30, K(7fc5394)), h->s->cpu.sp);
    if (actual != K(a8c8cd4))
        halt(h, 4, K(7fc5394), actual, 0);
}
static void execute(Context *h, U entry) {
    if (setjmp(h->fault))
        return;
    if (entry != K(815b890) && entry != K(a8c8cc4))
        halt(h, 4, entry, entry, 0);
    if (!h->s->cpu.sp_known)
        halt(h, 5, entry, 31, 8);
    h->r->physical = get(h, 0, entry);
    if (entry == K(815b890)) {
        set(h, 30, K(815b894)); /* Actual BL, preserving the parser's frame. */
        set(h, 16, 0xe);       /* Four MOVKs at 8727460..872746C. */
    }
    h->r->request = get(h, 16, entry);
    sign_lr(h, K(a8c8cc4));
    pair(h, K(a8c8cc8), 29, 30);
    set(h, 29, h->s->cpu.sp);
    set(h, 30, K(a8c8cd4));
    before_enter(h);
    h->s->cpu.sp = get(h, 29, K(a8c8cd4));
    unpair(h, K(a8c8cd8), 29, 30);
    h->r->stop = K(a8c8cdc);
    h->r->request_ready = 1;
}
int vm_sptm_register_cpu_entry_reference(
    const pmap_bootstrap_dt_bus *bus, U entry,
    const pmap_bootstrap_dt_state *input, register_cpu_result *result,
    pmap_bootstrap_dt_state *out) {
    if (!bus || !input || !result || !out)
        return 4;
    memset(result, 0, sizeof(*result));
    *out = *input;
    Context h = {.bus=bus, .s=out, .r=result};
    execute(&h, entry);
    return (int)result->status;
}
