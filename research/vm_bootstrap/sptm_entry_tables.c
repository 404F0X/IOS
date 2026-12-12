/* Actual _start table stores, linked S+6B0D0 through S+6B370.
 * Two identity-mapped 16 KiB pages and the initial high-VA 32 MiB blocks.
 * All scalar arithmetic and the post-tested store loops are uint64_t.
 */
#include "sptm_entry_tables.h"
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    sptm_entry_tables_result *out;
    U load;
} tables;

static U pc(const tables *t, U offset) { return t->load + offset - 0x4000; }

/* ADRP uses the executing instruction's page, including under relocation. */
static U page_address(const tables *t, U instruction, U target_page) {
    return (pc(t, instruction) & ~UINT64_C(0xfff))
        + target_page - (instruction & ~UINT64_C(0xfff));
}

static int store(tables *t, U instruction, U address, U value) {
    if (!t->bus || !t->bus->write ||
        !t->bus->write(t->bus->opaque, pc(t, instruction), address, 8, value)) {
        t->out->status = 2;
        t->out->stop = pc(t, instruction);
        t->out->missing = address;
        t->out->width = 8;
        return 0;
    }
    t->out->writes++;
    return 1;
}

/* CSEL LT follows signed CMP; avoid implementation-defined unsigned casts. */
static U signed_min(U left, U right) {
    U sign = UINT64_C(1) << 63;
    return (left ^ sign) < (right ^ sign) ? left : right;
}

int vm_sptm_entry_tables_reference(const mapper_bus *bus, U load,
    U virt, U phys, U size, sptm_entry_tables_result *out) {
    if (!out) return 4;
    memset(out, 0, sizeof(*out));
    tables t = {bus, out, load};
    U root0 = page_address(&t, 0x6b0d0, 0x10000);
    U root1 = page_address(&t, 0x6b0d4, 0xac000);
    out->root0 = root0;
    out->root1 = root1;

    /* 6B0E8: exactly 0x2000 individual eight-byte stores. Root1 is not
     * cleared by this scope; its original image storage stays caller-owned. */
    U address = root0, count = 0x2000;
    do {
        if (!store(&t, 0x6b0e8, address, 0)) return out->status;
        address += 8;
    } while (--count != 0);

    /* This is the NEXT 32 MiB boundary, including when phys was aligned. */
    U delta = ((phys + UINT64_C(0x2000000)) &
        UINT64_C(0xfffffffffe000000)) - phys;
    size -= delta;
    virt += delta;
    phys += delta;
    out->alignment_delta = delta;
    out->virt_base = virt;
    out->phys_base = phys;
    out->mem_size = size;

    U identity = page_address(&t, 0x6b130, 0x68000);
    out->identity_base = identity;
    U va = identity, pa = identity, remaining = 2;
    U table = root0 + 0x4000;
    U slot = root0 + (((va & UINT64_C(0x7ff000000000)) >> 36) << 3);
    if (!store(&t, 0x6b1a4, slot,
        (table & UINT64_C(0xfffffffff000)) | 3)) return out->status;
    U l2 = table;
    U chunk = 0x800 - ((va & UINT64_C(0x1ffc000)) >> 14);
    do {
        table += 0x4000;
        slot = l2 + (((va & UINT64_C(0xffe000000)) >> 25) << 3);
        if (!store(&t, 0x6b1ec, slot,
            (table & UINT64_C(0xfffffffff000)) | 3)) return out->status;
        chunk = signed_min(remaining, chunk);
        slot = table + (((va & UINT64_C(0x1ffc000)) >> 14) << 3);
        U pte = (pa & UINT64_C(0xffffffffc000)) | 0x603;
        count = chunk;
        do {
            if (!store(&t, 0x6b25c, slot, pte)) return out->status;
            slot += 8;
            pte += 0x4000;
        } while (--count != 0);
        remaining -= chunk;
        if (!remaining) break;
        va += chunk << 14;
        pa += chunk << 14;
        chunk = 0x800;
    } while (1);

    /* The real loop truncates size to whole 32 MiB blocks. Its first
     * iteration is unconditional, even for an initial zero block count. */
    remaining = size >> 25;
    table = root1;
    chunk = 0x800 - ((virt & UINT64_C(0xffe000000)) >> 25);
    do {
        table += 0x4000;
        slot = root1 + (((virt & UINT64_C(0x7ff000000000)) >> 36) << 3);
        if (!store(&t, 0x6b2dc, slot,
            (table & UINT64_C(0xfffffffff000)) | 3)) return out->status;
        chunk = signed_min(remaining, chunk);
        slot = table + (((virt & UINT64_C(0xffe000000)) >> 25) << 3);
        U pte = (phys & UINT64_C(0xfffffe000000)) | 0x601;
        count = chunk;
        do {
            if (!store(&t, 0x6b34c, slot, pte)) return out->status;
            slot += 8;
            pte += 0x2000000;
        } while (--count != 0);
        U before_sub = remaining;
        remaining -= chunk;
        out->exit_nzcv = ((remaining >> 63) << 31) |
            ((U)(remaining == 0) << 30) | ((U)(before_sub >= chunk) << 29) |
            ((((before_sub ^ chunk) & (before_sub ^ remaining)) >> 63) << 28);
        if (!remaining) break;
        virt += chunk << 25;
        phys += chunk << 25;
        chunk = 0x800;
    } while (1);
    out->stop = pc(&t, 0x6b374);
    return 0;
}
