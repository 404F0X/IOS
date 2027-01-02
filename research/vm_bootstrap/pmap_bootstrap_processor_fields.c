/* Readable ordinary fragments of AppleARMSMP::cpu_boot_thread and
 * ml_processor_register, exact 21G93 memory PCs. Public counterparts:
 * iokit/Kernel/arm/AppleARMSMP.cpp:203..223;
 * osfmk/arm64/machine_routines.c:1476..1490.
 * The component deliberately ends before IOPMGR and cluster-master atomics.
 */
#include "pmap_bootstrap_processor_fields.h"
#include <setjmp.h>
#include <string.h>

#define K(offset) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##offset))

typedef struct {
    const processor_fields_bus *bus;
    processor_fields_result *result;
    jmp_buf fault;
} context;

static uint64_t read_word(context *c, uint64_t pc, uint64_t address, unsigned n)
{
    uint64_t value;
    if (!c->bus->read(c->bus->opaque, pc, address, n, &value)) {
        c->result->status = 1;
        c->result->stop = pc;
        c->result->missing = address;
        c->result->width = n;
        longjmp(c->fault, 1);
    }
    ++c->result->reads;
    return value;
}

static void write_word(context *c, uint64_t pc, uint64_t address,
                       unsigned n, uint64_t value)
{
    if (!c->bus->write(c->bus->opaque, pc, address, n, value)) {
        c->result->status = 2;
        c->result->stop = pc;
        c->result->missing = address;
        c->result->width = n;
        longjmp(c->fault, 1);
    }
    ++c->result->writes;
}

static void zero_words(context *c, uint64_t pc, uint64_t address, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; i += 8)
        write_word(c, pc, address + i, 8, 0);
}

static void processor_info_from_row(context *c, processor_fields_frame *f)
{
    uint64_t *x = f->x;
    x[8] = f->sp + 0x38;
    x[22] = x[8] + 8;
    x[20] = K(7a65000);
    x[24] = read_word(c, K(86ff44c), x[20] + 0x250, 8);
    x[8] = x[24] + x[23];
    x[25] = read_word(c, K(86ff454), x[8], 4);
    zero_words(c, K(86ff458), f->sp + 0x28, 16);
    f->q[0] = f->q[1] = 0;
    for (unsigned i = 0; i < 4; ++i)
        zero_words(c, K(86ff460) + 4 * i, x[22] + 0x20 * i, 32);
    write_word(c, K(86ff470), x[22] + 0x80, 8, 0);
    write_word(c, K(86ff474), f->sp + 0x38, 8, x[25]);
    x[9] = read_word(c, K(86ff478), x[8] + 4, 4);
    write_word(c, K(86ff47c), f->sp + 0xa0, 4, x[9]);
    write_word(c, K(86ff47c), f->sp + 0xa4, 4, x[25]);
    /* row cluster_id, cluster_type, L2 size/ID and L3 size/ID. */
    static const unsigned row_offsets[] = {8, 0x10, 0x18, 0x1c, 0x20, 0x24};
    static const unsigned output_offsets[] = {0xac, 0xb0, 0xb8, 0xb4, 0xc0, 0xbc};
    for (unsigned i = 0; i < 6; ++i) {
        uint64_t value = read_word(c, K(86ff480) + 8 * i, x[8] + row_offsets[i], 4);
        if (i == 5)
            x[8] = value;
        else
            x[9] = value;
        write_word(c, K(86ff484) + 8 * i, f->sp + output_offsets[i], 4, value);
    }
    c->result->stop = K(86ff4b0);
}

static void cpu_fields_from_info(context *c, processor_fields_frame *f)
{
    uint64_t *x = f->x;
    x[8] = read_word(c, K(815cf14), x[20] + 0x74, 4);
    write_word(c, K(815cf18), x[22] + 0x1e0, 4, x[8]);
    /* The original keeps cluster_id live in W8 while copying four cache fields. */
    for (unsigned i = 0; i < 4; ++i) {
        x[9] = read_word(c, K(815cf1c) + 8 * i, x[20] + 0x7c + 4 * i, 4);
        write_word(c, K(815cf20) + 8 * i, x[22] + 0x1e4 + 4 * i, 4, x[9]);
    }
    x[9] = read_word(c, K(815cf3c), x[22], 2);
    x[10] = ((uint32_t)x[8] << 12) & UINT64_C(0xff000);
    x[10] |= x[9] & UINT64_C(0xfff);
    write_word(c, K(815cf4c), x[22] + 0x428, 8, x[10]);
    c->result->stop = K(815cf50);
}

int vm_boot_processor_fields(const processor_fields_bus *bus, uint64_t entry,
                              processor_fields_frame *frame,
                              processor_fields_result *result)
{
    memset(result, 0, sizeof(*result));
    result->stop = entry;
    context c = { .bus = bus, .result = result };
    if (setjmp(c.fault))
        return (int)result->status;
    if (entry == K(86ff440))
        processor_info_from_row(&c, frame);
    else if (entry == K(815cf14))
        cpu_fields_from_info(&c, frame);
    else
        result->status = 3;
    return (int)result->status;
}
