/* Structured cold _start control continuation. No architecture operation is
 * silently retired: the caller's explicit action/bank supplies its effect. */
#include "sptm_entry_control.h"
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_entry_control_result *r;
    U load;
} control;

static U pc(const control *h, U off) { return h->load + off - 0x4000; }
static U page_address(const control *h, U instruction, U page) {
    return (pc(h, instruction) & ~UINT64_C(0xfff))
        + page - (instruction & ~UINT64_C(0xfff));
}
static void reg(control *h, unsigned n, U value) {
    h->r->x[n] = value;
    h->r->defined_mask |= UINT64_C(1) << n;
}
static int action(control *h, unsigned kind, U off, U word, U operand,
    U *value) {
    U output = 0;
    h->r->pc = pc(h, off);
    if (!h->bus || !h->bus->action ||
        !h->bus->action(h->bus->opaque, kind, h->r->pc, operand, &output)) {
        h->r->status = 3;
        h->r->stop = h->r->pc;
        h->r->missing = word;
        h->r->failed_kind = kind;
        h->r->failed_operand = operand;
        return 0;
    }
    h->r->actions++;
    if (value) *value = output;
    h->r->pc += 4;
    return 1;
}
static int barrier(control *h, U off, U word) {
    return action(h, SPTM_ENTRY_CONTROL_BARRIER, off, word, word, NULL);
}
static int msr(control *h, U off, U word, U value) {
    return action(h, SPTM_ENTRY_CONTROL_MSR, off, word, value, NULL);
}
static int tlbi(control *h, U off) {
    return action(h, SPTM_ENTRY_CONTROL_TLBI, off,
        UINT64_C(0xd508871f), UINT64_C(0xd508871f), NULL);
}

int vm_sptm_entry_control_reference(const mapper_bus *bus, U load,
    const sptm_entry_control_input *input, sptm_entry_control_result *r) {
    if (!r) return 4;
    memset(r, 0, sizeof(*r));
    control h = {bus, r, load};
    r->pc = pc(&h, 0x6b374);
    if (!input) {
        r->status = 4;
        r->stop = r->pc;
        return 4;
    }
    reg(&h, 20, input->raw_bootargs);
    reg(&h, 22, input->virt_base);
    reg(&h, 23, input->phys_base);
    reg(&h, 25, input->root0);
    reg(&h, 26, input->root1);
    r->sp = input->sp;
    r->nzcv = input->nzcv;

    if (!barrier(&h, 0x6b374, UINT64_C(0xd5033b9f))) return r->status;
    reg(&h, 30, page_address(&h, 0x6b378, 0x73000) + 0x638);
    reg(&h, 21, r->x[20]);
    reg(&h, 0, page_address(&h, 0x6b384, 0xbc000)
        + r->x[22] - r->x[23]);
    U selected_sp;
    if (!action(&h, SPTM_ENTRY_CONTROL_MSR, 0x6b394,
        UINT64_C(0xd50040bf), 0, &selected_sp)) return r->status;
    r->sp = selected_sp;
    if (!action(&h, SPTM_ENTRY_CONTROL_SP, 0x6b398,
        UINT64_C(0x9100001f), r->x[0], NULL)) return r->status;
    r->sp = r->x[0];
    reg(&h, 24, 1);
    /* 6B3A0 branches directly to544. Warm CPU discovery400..540 is not
     * reached by this cold continuation and supplies none of its inputs. */
    reg(&h, 0, 1);
    if (!msr(&h, 0x6b548, UINT64_C(0xd51ef100), r->x[0])) return r->status;
    if (!barrier(&h, 0x6b54c, UINT64_C(0xd5033fdf))) return r->status;
    if (!tlbi(&h, 0x6b550)) return r->status;
    if (!barrier(&h, 0x6b554, UINT64_C(0xd5033b9f))) return r->status;
    reg(&h, 0, UINT64_C(0x2020a52a302afaf5));
    if (!msr(&h, 0x6b568, UINT64_C(0xd51ef1c0), r->x[0])) return r->status;
    reg(&h, 0, 0);
    if (!msr(&h, 0x6b570, UINT64_C(0xd51ef100), r->x[0])) return r->status;
    if (!barrier(&h, 0x6b574, UINT64_C(0xd5033fdf))) return r->status;
    if (!tlbi(&h, 0x6b578)) return r->status;
    if (!barrier(&h, 0x6b57c, UINT64_C(0xd5033b9f))) return r->status;
    reg(&h, 1, UINT64_C(0x000800336511a511));
    if (!msr(&h, 0x6b590, UINT64_C(0xd5182041), r->x[1])) return r->status;
    reg(&h, 0, r->x[25] & UINT64_C(0xffffffffffff));
    if (!barrier(&h, 0x6b598, UINT64_C(0xd5033b9f))) return r->status;
    if (!msr(&h, 0x6b59c, UINT64_C(0xd5182000), r->x[0])) return r->status;
    if (!barrier(&h, 0x6b5a0, UINT64_C(0xd5033fdf))) return r->status;
    reg(&h, 0, r->x[26] & UINT64_C(0xffffffffffff));
    if (!msr(&h, 0x6b5a8, UINT64_C(0xd5182020), r->x[0])) return r->status;

    /* Straight-line MOV/ORR construction at5AC..5EC; X1 retains the last
     * MOV operand as it does in the original, in addition to MAIR's X0. */
    reg(&h, 1, UINT64_C(0x0c00000000000000));
    reg(&h, 0, UINT64_C(0xff) | UINT64_C(0x1000000) |
        UINT64_C(0xa00000) | UINT64_C(0x4000) |
        UINT64_C(0xff00000000) | UINT64_C(0xd000000000000) |
        UINT64_C(0x40000000000) | r->x[1]);
    if (!msr(&h, 0x6b5f0, UINT64_C(0xd518a200), r->x[0])) return r->status;
    if (!barrier(&h, 0x6b5f4, UINT64_C(0xd5033fdf))) return r->status;
    if (!tlbi(&h, 0x6b5f8)) return r->status;
    if (!barrier(&h, 0x6b5fc, UINT64_C(0xd5033b9f))) return r->status;
    U vbar;
    if (!action(&h, SPTM_ENTRY_CONTROL_MRS, 0x6b600,
        UINT64_C(0xd538c000), UINT64_C(0xd538c000), &vbar)) return r->status;
    reg(&h, 0, vbar + r->x[22] - r->x[23]);
    if (!msr(&h, 0x6b60c, UINT64_C(0xd518c000), r->x[0])) return r->status;
    r->pc = r->stop = pc(&h, 0x6b610);
    return 0;
}
