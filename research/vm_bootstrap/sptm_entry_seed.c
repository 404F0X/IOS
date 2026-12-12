/* Raw BootArgs/image bytes -> actual cold _start pre-table state. */
#include "sptm_entry_seed.h"
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_entry_seed_result *r;
    U load;
} seed;

static U pc(const seed *s, U off) { return s->load + off - 0x4000; }
static U page_address(const seed *s, U off, U page) {
    return (pc(s, off) & ~UINT64_C(0xfff))
        + page - (off & ~UINT64_C(0xfff));
}
static void reg(seed *s, unsigned n, U value) {
    s->r->x[n] = value;
    s->r->defined_mask |= UINT64_C(1) << n;
}
static int fault(seed *s, unsigned status, U off, U missing, U width) {
    s->r->status = status;
    s->r->pc = s->r->stop = pc(s, off);
    s->r->missing = missing;
    s->r->width = width;
    return 0;
}
static int load_reg(seed *s, U off, unsigned n, U address, unsigned width) {
    U value = 0;
    if (!s->bus || !s->bus->read ||
        !s->bus->read(s->bus->opaque, pc(s, off), address, width, &value))
        return fault(s, 1, off, address, width);
    s->r->reads++;
    if (width == 4) value &= UINT64_C(0xffffffff);
    reg(s, n, value);
    return 1;
}
static int store(seed *s, U off, U address, unsigned width, U value) {
    if (width == 4) value &= UINT64_C(0xffffffff);
    if (!s->bus || !s->bus->write ||
        !s->bus->write(s->bus->opaque, pc(s, off), address, width, value))
        return fault(s, 2, off, address, width);
    s->r->writes++;
    return 1;
}
static int action(seed *s, unsigned kind, U off, U word, U operand, U *out) {
    U value = 0;
    if (!s->bus || !s->bus->action ||
        !s->bus->action(s->bus->opaque, kind, pc(s, off), operand, &value)) {
        s->r->failed_kind = kind;
        s->r->failed_operand = operand;
        return fault(s, 3, off, word, 0);
    }
    s->r->actions++;
    if (out) *out = value;
    return 1;
}
static int msr(seed *s, U off, U word, U value) {
    return action(s, 13, off, word, value, NULL);
}
static int mrs(seed *s, U off, U word) {
    U value;
    if (!action(s, 12, off, word, word, &value)) return 0;
    reg(s, 0, value);
    return 1;
}
static void compare(seed *s, U a, U b) {
    U difference = a - b;
    s->r->nzcv = ((difference >> 63) << 31)
        | (difference == 0 ? UINT64_C(0x40000000) : 0)
        | (a >= b ? UINT64_C(0x20000000) : 0)
        | ((((a ^ b) & (a ^ difference)) >> 63) << 28);
}

int vm_sptm_entry_seed_reference(const mapper_bus *bus, U load,
    const sptm_entry_seed_input *input, sptm_entry_seed_result *r) {
    if (!r) return 4;
    memset(r, 0, sizeof(*r));
    seed s = {bus, r, load};
    r->pc = pc(&s, 0x68388);
    if (!input) {
        r->status = 4;
        r->stop = r->pc;
        return 4;
    }
    reg(&s, 0, input->raw_bootargs);
    r->sp = input->sp;
    r->nzcv = input->nzcv;
    /*68388 is the actual direct branch; it has no data or action effect. */
    if (!msr(&s, 0x6b000, UINT64_C(0xd510109f), 0)) return r->status;
    if (!msr(&s, 0x6b004, UINT64_C(0xd5034fdf), 15)) return r->status;
    reg(&s, 20, r->x[0]);
    reg(&s, 5, 0);
    if (!load_reg(&s, 0x6b010, 0, r->x[20], 8)) return r->status;
    compare(&s, r->x[0], 3);
    /* B.LT is signed, not a host revision-number normalization. */
    U sign = UINT64_C(1) << 63;
    if ((r->x[0] ^ sign) >= (UINT64_C(3) ^ sign)) {
        if (!load_reg(&s, 0x6b01c, 5, r->x[20] + 0x480, 8))
            return r->status;
        if (r->x[5]) {
            reg(&s, 0, UINT64_C(0x4d545053));
            if (!store(&s, 0x6b034, r->x[5], 8, r->x[0])) return r->status;
            reg(&s, 0, 2);
            if (!store(&s, 0x6b048, r->x[5] + 8, 8, r->x[0])) return r->status;
            if (!store(&s, 0x6b04c, r->x[5] + 0x10, 8, 0)) return r->status;
            if (!store(&s, 0x6b050, r->x[5] + 0x48, 8, 0)) return r->status;
        }
    }
    reg(&s, 1, page_address(&s, 0x6b054, 0x6a000));
    reg(&s, 2, r->x[1] + 8);
    reg(&s, 3, r->x[1] + 0x10);
    reg(&s, 4, r->x[1] + 0x20);
    if (!load_reg(&s, 0x6b064, 0, r->x[2], 4)) return r->status;
    if (!r->x[0]) {
        reg(&s, 0, page_address(&s, 0x6b06c, 0x4000));
        if (!store(&s, 0x6b074, r->x[3], 8, r->x[0])) return r->status;
        reg(&s, 0, 1);
        if (!store(&s, 0x6b07c, r->x[2], 4, r->x[0])) return r->status;
        if (!store(&s, 0x6b080, r->x[4], 8, r->x[5])) return r->status;
    }
    reg(&s, 0, page_address(&s, 0x6b084, 0x69000));
    if (!msr(&s, 0x6b08c, UINT64_C(0xd518c000), r->x[0])) return r->status;
    if (!load_reg(&s, 0x6b090, 22, r->x[20] + 8, 8)) return r->status;
    if (!load_reg(&s, 0x6b094, 23, r->x[20] + 0x10, 8)) return r->status;
    if (!load_reg(&s, 0x6b098, 24, r->x[20] + 0x18, 8)) return r->status;
    if (!mrs(&s, 0x6b09c, UINT64_C(0xd5384240))) return r->status;
    compare(&s, r->x[0], 8);
    if (r->x[0] == 8) {
        if (!mrs(&s, 0x6b0a8, UINT64_C(0xd53c1100))) return r->status;
        reg(&s, 0, r->x[0] | UINT64_C(0x408000000));
        if (!msr(&s, 0x6b0b4, UINT64_C(0xd51c1100), r->x[0])) return r->status;
        if (!action(&s, 11, 0x6b0b8, UINT64_C(0xd5033fdf),
            UINT64_C(0xd5033fdf), NULL)) return r->status;
        if (!msr(&s, 0x6b0bc, UINT64_C(0xd51ce07f), 0)) return r->status;
        if (!msr(&s, 0x6b0c0, UINT64_C(0xd519f99f), 0)) return r->status;
        if (!mrs(&s, 0x6b0c4, UINT64_C(0xd53c1240))) return r->status;
        reg(&s, 0, r->x[0] | 8);
        if (!msr(&s, 0x6b0cc, UINT64_C(0xd51c1240), r->x[0])) return r->status;
    }
    r->pc = r->stop = pc(&s, 0x6b0d0);
    return 0;
}
