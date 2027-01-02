/* T8132 NVMe's actual missing /arm-io/ans diagnostic caller, no panic body. */
#include "sptm_nvme_source_diagnostic.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base, entry;
    sptm_io_ranges_result *r;
    sptm_boot_allocate_state *s;
    jmp_buf fault;
} Context;
#define S(off) (h->base + UINT64_C(0x##off))
#define BIT(n) (UINT64_C(1) << (n))

static void halt(Context *h, unsigned status, U pc, U missing, U width) {
    h->r->status = status;
    h->r->stop = pc;
    h->r->missing = missing;
    h->r->width = width;
    longjmp(h->fault, 1);
}

static void execute(Context *h) {
    if (setjmp(h->fault)) return;
    if (h->entry != S(787bc)) halt(h, 4, h->entry, h->entry, 0);
    /* 30C77CE8 ADR X8,7759; D503201F NOP. */
    h->s->x[8] = S(7759);
    h->s->known_mask |= BIT(8);
    /* F90003E8 STR X8,[SP]. */
    if (!h->s->sp_known) halt(h, 5, S(787c4), 31, 8);
    if (!h->bus->write || !h->bus->write(h->bus->opaque,
            S(787c4), h->s->sp, 8, h->s->x[8]))
        halt(h, 2, S(787c4), h->s->sp, 8);
    h->r->writes++;
    /* 30C77F20 ADR X0,77AD; D503201F NOP; 940070AD BL94A84. */
    h->s->x[0] = S(77ad);
    h->s->x[30] = S(787d4);
    h->s->known_mask |= BIT(0) | BIT(30);
    h->r->pending = (service_table_call){.pc = S(787d0), .target = S(94a84),
        .return_pc = S(787d4), .defined_argument_mask = 1};
    memcpy(h->r->pending.arguments, h->s->x, sizeof(h->r->pending.arguments));
    h->r->value = h->s->x[0];
    halt(h, 4, S(94a84), S(94a84), 0);
}

int vm_sptm_nvme_source_diagnostic_reference(const mapper_bus *bus, U base,
    U entry, const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input;
    else memset(out, 0, sizeof(*out));
    if (!bus || !input) {
        result->status = 4;
        result->stop = result->missing = entry;
        return 4;
    }
    Context context = {.bus = bus, .base = base, .entry = entry, .r = result, .s = out};
    execute(&context);
    return (int)result->status;
}
