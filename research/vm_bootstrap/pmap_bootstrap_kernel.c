/* Actual21G93 normal pmap initialization, same live stack and active CPU. */
#include "pmap_bootstrap_kernel.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *b;
    pmap_bootstrap_kernel_result *r;
    pmap_steal_mapping_state f;
    U qm;
    jmp_buf fault;
} H;
static void stop(H *h, unsigned s, U pc, U a, U n) {
    h->r->status = s;
    h->r->stop = pc;
    h->r->missing = a;
    h->r->width = n;
    longjmp(h->fault, 1);
}
static U reg(H *h, unsigned j, U pc) {
    if (!(h->f.known_mask >> j & 1))
        stop(h, 5, pc, j, 8);
    return h->f.x[j];
}
static void set(H *h, unsigned j, U v) {
    h->f.x[j] = v;
    h->f.known_mask |= UINT64_C(1) << j;
}
static U rd(H *h, U pc, U a, unsigned n) {
    U v = 0;
    if (!h->b || !h->b->read || !h->b->read(h->b->opaque, pc, a, n, &v))
        stop(h, 1, pc, a, n);
    h->r->reads++;
    return n < 8 ? v & ((UINT64_C(1) << (8 * n)) - 1) : v;
}
static void wr(H *h, U pc, U a, unsigned n, U v) {
    if (n < 8)
        v &= (UINT64_C(1) << (8 * n)) - 1;
    if (!h->b || !h->b->write || !h->b->write(h->b->opaque, pc, a, n, v))
        stop(h, 2, pc, a, n);
    h->r->writes++;
}
static void pair(H *h, U pc, U a, U v, U w) {
    wr(h, pc, a, 8, v);
    wr(h, pc, a + 8, 8, w);
}
static void save(H *h, U pc, U a, unsigned i, unsigned j) {
    U v = reg(h, i, pc), w = reg(h, j, pc);
    pair(h, pc, a, v, w);
}
static void pac(H *h, U pc) {
    U v = h->f.sp, lr = reg(h, 30, pc);
    if (!h->f.sp_known)
        stop(h, 5, pc, 31, 8);
    if (!h->b || !h->b->action || !h->b->action(h->b->opaque, 17, pc, lr, &v))
        stop(h, 3, pc, UINT64_C(0xd503237f), 0);
    h->r->actions++;
    set(h, 30, v);
}
static void pv(H *h) {
    h->r->pv_call_entered = 1;
    pac(h, K(814cc68));
    h->f.sp -= 0x60;
    U sp = h->f.sp;
    save(h, K(814cc70), sp + 0x30, 22, 21);
    save(h, K(814cc74), sp + 0x40, 20, 19);
    save(h, K(814cc78), sp + 0x50, 29, 30);
    set(h, 29, sp + 0x50);
    pair(h, K(814cc80), sp + 0x20, 0, 0);
    wr(h, K(814cc84), sp + 0x1c, 4, 0);
    set(h, 1, K(70af8dc));
    set(h, 2, sp + 0x28);
    set(h, 0, 0);
    set(h, 30, K(814cc9c));
    h->r->pending = (service_table_call){.pc = K(814cc98),
                                         .target = K(8700a50),
                                         .return_pc = K(814cc9c),
                                         .arguments = {h->f.x[0], h->f.x[1], h->f.x[2]},
                                         .defined_argument_mask = 7};
    stop(h, 4, K(8700a50), K(8700a50), 0);
}
static void data(H *h) {
    h->r->data_call_entered = 1;
    pac(h, K(814ca24));
    h->f.sp -= 0x70;
    U sp = h->f.sp;
    for (unsigned i = 0; i < 4; i++)
        save(h, K(814ca2c) + 4 * i, sp + 0x20 + 16 * i, 26 - 2 * i, 25 - 2 * i);
    save(h, K(814ca3c), sp + 0x60, 29, 30);
    set(h, 29, sp + 0x60);
    set(h, 22, 0x275);
    set(h, 21, K(79d8000));
    wr(h, K(814ca4c), h->f.x[21] + 0x8c0, 4, h->f.x[22]);
    set(h, 8, 0x3b00);
    set(h, 9, K(79d8000));
    wr(h, K(814ca58), h->f.x[9] + 0x8c4, 4, h->f.x[8]);
    set(h, 8, K(ab9b000));
    set(h, 23, rd(h, K(814ca60), h->f.x[8] + 0xfb0, 8));
    h->r->mem_size = h->f.x[23];
    set(h, 24, h->f.x[23] >> 14);
    set(h, 25, 0x3fff);
    set(h, 8, h->f.x[25] + ((U)(uint32_t)h->f.x[24] << 3));
    set(h, 26, h->f.x[8] & UINT64_C(0xfffffc000));
    h->r->pv_bytes = h->f.x[26];
    set(h, 30, K(814ca78));
    pv(h);
}
static void run(H *h) {
    set(h, 23, K(ab81820));
    U p = h->f.x[23];
    h->r->kernel_pmap = p;
    wr(h, K(8141b18), p + 0x98, 2, 0);
    set(h, 8, K(79d9000));
    set(h, 8, rd(h, K(8141b20), h->f.x[8] + 0x100, 8));
    set(h, 9, K(79d9000));
    set(h, 9, rd(h, K(8141b28), h->f.x[9] + 0xf8, 8));
    h->r->root_va = h->f.x[8];
    h->r->root_pa = h->f.x[9];
    pair(h, K(8141b2c), p, h->f.x[8], h->f.x[9]);
    set(h, 8, K(700e000));
    h->f.q[0] = rd(h, K(8141b34), h->f.x[8] + 0xc50, 8);
    h->f.q[1] = rd(h, K(8141b34), h->f.x[8] + 0xc58, 8);
    h->qm |= 1;
    pair(h, K(8141b38), p + 0x10, h->f.q[0], h->f.q[1]);
    set(h, 8, 1);
    wr(h, K(8141b40), p + 0x88, 4, h->f.x[8]);
    set(h, 9, 0x101);
    wr(h, K(8141b48), p + 0x94, 2, h->f.x[9]);
    wr(h, K(8141b4c), p + 0x92, 1, 0);
    set(h, 9, K(79d85b0));
    h->r->attribute = h->f.x[9];
    wr(h, K(8141b58), p + 0x20, 8, h->f.x[9]);
    pair(h, K(8141b5c), p + 0x60, 0, 0);
    wr(h, K(8141b60), p + 0x80, 8, 0);
    wr(h, K(8141b64), p + 0x9a, 1, h->f.x[8]);
    wr(h, K(8141b68), p + 0x90, 2, 0);
    set(h, 9, K(79d1000));
    set(h, 9, rd(h, K(8141b70), h->f.x[9] + 0xcc0, 4));
    set(h, 9, ((uint32_t)h->f.x[9] >> 15) & 2);
    set(h, 10, 0x42);
    set(h, 9, (uint32_t)(h->f.x[9] ^ h->f.x[10]));
    set(h, 10, K(700d000));
    h->f.q[0] = rd(h, K(8141b88), h->f.x[10] + 0xa10, 8);
    h->f.q[1] = 0;
    h->qm |= 1;
    wr(h, K(8141b8c), p + 0x30, 8, h->f.q[0]);
    wr(h, K(8141b90), p + 0x38, 2, 0);
    wr(h, K(8141b94), p + 0x3a, 2, h->f.x[9]);
    wr(h, K(8141b98), p + 0x3c, 4, 0);
    set(h, 9, reg(h, 0, K(8141b9c)) + 0x14);
    U a = h->f.x[9], old = rd(h, K(8141ba0), a, 4);
    wr(h, K(8141ba0), a, 4, (uint32_t)(old + reg(h, 8, K(8141ba0))));
    set(h, 9, old);
    set(h, 9, rd(h, K(8141ba4), h->f.x[0] + 4, 4));
    if (h->f.x[9] & UINT64_C(0x80000000))
        stop(h, 3, K(8141bac), UINT64_C(0xb8280008), 0);
    set(h, 8, K(7ad5000));
    set(h, 8, rd(h, K(8141bc4), h->f.x[8] + 0x4b0, 8));
    set(h, 8, rd(h, K(8141bc8), h->f.x[8] + 0x68, 4));
    set(h, 24, K(79d8000));
    wr(h, K(8141bd0), h->f.x[24] + 0x7b4, 4, h->f.x[8]);
    h->r->num_asids = h->f.x[8];
    set(h, 8, (uint32_t)(h->f.x[8] + 63));
    set(h, 8, (uint32_t)h->f.x[8] >> 3);
    set(h, 25, h->f.x[8] & 0x1ffffff8);
    h->r->bitmap_bytes = h->f.x[25];
    set(h, 30, K(8141be4));
    data(h);
}
/* Keep the mutable frame in the caller so a strict stop via longjmp
 * preserves every live register and the SIMD validity mask. */
static void execute(H *h) {
    if (!setjmp(h->fault))
        run(h);
}
int vm_pmap_bootstrap_kernel_reference(const mapper_bus *b, U entry,
                                       const pmap_steal_mapping_state *input, U qm,
                                       pmap_bootstrap_kernel_result *r,
                                       pmap_steal_mapping_state *out) {
    if (!r)
        return 4;
    memset(r, 0, sizeof(*r));
    H h = {.b = b, .r = r, .qm = qm};
    if (input)
        h.f = *input;
    if (!input || entry != K(8141b10)) {
        r->status = 4;
        r->stop = r->missing = entry;
    } else
        execute(&h);
    r->q_known_mask = h.qm;
    h.f.q_known = (h.qm == UINT64_C(0xffffffff));
    if (out)
        *out = h.f;
    return (int)r->status;
}
