/* M4 boot layout. The first allocation is also a resumable checkpoint. */
#include "sptm_entry_slot_cpu_stacks.h"
#include "sptm_cpu_page_allocate.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
typedef struct {
    const mapper_bus *bus;
    U base;
    sptm_boot_allocate_state *state;
    sptm_cpu_stacks_result *result;
    jmp_buf fault;
} Context;

#define AT(offset) (ctx->base + (offset))

static void halt(Context *ctx, unsigned status, U pc, U missing, U width) {
    ctx->result->status = status;
    ctx->result->stop = pc;
    ctx->result->missing = missing;
    ctx->result->width = width;
    longjmp(ctx->fault, 1);
}

static U reg(Context *ctx, U pc, unsigned index) {
    if (!(ctx->state->known_mask >> index & 1))
        halt(ctx, 5, pc, index, 8);
    return ctx->state->x[index];
}

static void set(Context *ctx, unsigned index, U value) {
    ctx->state->x[index] = value;
    ctx->state->known_mask |= UINT64_C(1) << index;
}

static U read_word(Context *ctx, U pc, U address, unsigned width) {
    U value = 0;
    if (!ctx->bus->read(ctx->bus->opaque, pc, address, width, &value))
        halt(ctx, 1, pc, address, width);
    ctx->result->reads++;
    return width == 4 ? (uint32_t)value : value;
}

static void write_word(Context *ctx, U pc, U address, U value) {
    if (!ctx->bus->write(ctx->bus->opaque, pc, address, 8, value))
        halt(ctx, 2, pc, address, 8);
    ctx->result->writes++;
}

static U action(Context *ctx, unsigned kind, U pc, U word, U operand, U modifier) {
    U value = modifier;
    if (!ctx->bus->action(ctx->bus->opaque, kind, pc, operand, &value))
        halt(ctx, 3, pc, word, 0);
    ctx->result->actions++;
    return value;
}

static U subtract(Context *ctx, U a, U b) {
    U diff = a - b;
    ctx->state->nzcv = (diff >> 63 ? 8 : 0) | (!diff ? 4 : 0) |
                       (a >= b ? 2 : 0) | (((a ^ b) & (a ^ diff)) >> 63);
    ctx->state->nzcv_known = 1;
    return diff;
}

static void page(Context *ctx, U call, unsigned kind) {
    set(ctx, 0, kind);
    set(ctx, 1, 1);
    set(ctx, 2, 2);
    set(ctx, 30, call + 4);
    sptm_boot_allocate_result allocation = {0};
    sptm_boot_allocate_state next = *ctx->state;
    int status = vm_sptm_cpu_page_allocate(ctx->bus, ctx->base, ctx->state, &allocation, &next);
    *ctx->state = next;
    ctx->result->reads += allocation.reads;
    ctx->result->writes += allocation.writes;
    ctx->result->actions += allocation.actions;
    if (status || !allocation.returned || allocation.stop != call + 4)
        halt(ctx, status ? (unsigned)status : 4, allocation.stop, allocation.missing, allocation.width);
    ctx->result->allocations++;
    ctx->result->q0_zeroed = 1;
}

/* Each inlined region scan has a different literal-load and fallback PC. */
typedef struct {
    U flags, first, fallback, linear;
    unsigned source;
} Scan;
static const Scan first_stack = {0x89728, 0x8974c, 0x89778, 0x898cc, 19};
static const Scan boot_base = {0x8978c, 0x897b0, 0x897dc, 0x89920, 19};
static const Scan second_stack = {0x89804, 0x89828, 0x89850, 0x898e8, 0};
static const Scan context_page = {0x89880, 0x898a4, 0x896e4, 0x89904, 0};
static const Scan shared_first = {0x8995c, 0x8998c, 0x899b4, 0x89cdc, 0};
static const Scan shared_second = {0x899e4, 0x89a0c, 0x89a34, 0x89cf8, 0};

static void translate(Context *ctx, const Scan *scan) {
    U flags = AT(scan->flags);
    U pa = reg(ctx, flags, scan->source);
    set(ctx, 8, read_word(ctx, flags, reg(ctx, flags, 21), 8));
    U *x = ctx->state->x;
    if (!(x[8] & 0x100)) {
        U linear = AT(scan->linear);
        if (scan == &shared_first) {
            set(ctx, 20, AT(0x5b000));
            set(ctx, 19, AT(0x59000));
        }
        U skip = scan == &shared_second ? 0 : 4;
        set(ctx, 8, read_word(ctx, linear + skip, AT(0x5bb40), 8));
        set(ctx, 9, read_word(ctx, linear + skip * 2 + 4, AT(0x59220), 8));
        set(ctx, 8, pa - x[8]);
        set(ctx, 0, x[8] + x[9]);
        return;
    }
    U count = reg(ctx, flags + 8, 27) + 0xa58;
    set(ctx, 8, read_word(ctx, flags + 8, count, 4));
    if (scan == &shared_first) {
        set(ctx, 19, AT(0x59000));
        set(ctx, 20, AT(0x5b000));
    }
    U pc = AT(scan->first);
    if (x[8])
        set(ctx, 9, scan == &shared_first || scan == &shared_second ?
                      AT(0xa5a68) : reg(ctx, pc, 25));
    while (x[8]) {
        set(ctx, 11, read_word(ctx, pc, x[9] - 8, 8));
        set(ctx, 10, subtract(ctx, pa, x[11]));
        if (pa >= x[11]) {
            set(ctx, 12, read_word(ctx, pc + 12, x[9] + 8, 4));
            set(ctx, 11, x[11] + (x[12] << 14));
            subtract(ctx, x[11], pa);
            if (x[11] > pa) {
                set(ctx, 8, read_word(ctx, pc + 28, x[9], 8));
                set(ctx, 0, x[10] + x[8]);
                return;
            }
        }
        set(ctx, 9, x[9] + 24);
        set(ctx, 8, subtract(ctx, x[8], 1));
    }
    set(ctx, 0, pa);
    halt(ctx, 4, AT(scan->fallback), AT(0x8d558), 0);
}

static void allocate_row(Context *ctx) {
    U *x = ctx->state->x;
    page(ctx, AT(0x89720), 2);
    set(ctx, 19, reg(ctx, AT(0x89724), 0));
    translate(ctx, &first_stack);
    set(ctx, 8, x[0] + 0x4000);
    U index = reg(ctx, AT(0x89780), 20);
    U record = index * reg(ctx, AT(0x89780), 22) + reg(ctx, AT(0x89780), 24);
    set(ctx, 9, record);
    write_word(ctx, AT(0x89784), record + 0x420, x[8]);
    if (!index) {
        translate(ctx, &boot_base);
        write_word(ctx, AT(0x897e0), reg(ctx, AT(0x897e0), 23) + 0x278, x[0]);
    }
    page(ctx, AT(0x897f0), 1);
    page(ctx, AT(0x89800), 2);
    translate(ctx, &second_stack);
    set(ctx, 8, x[0] + 0x4000);
    set(ctx, 9, record);
    write_word(ctx, AT(0x8985c), record + 0x428, x[8]);
    page(ctx, AT(0x8986c), 1);
    page(ctx, AT(0x8987c), 0x22);
    translate(ctx, &context_page);
    set(ctx, 8, record);
    write_word(ctx, AT(0x896ec), record + 0x430, x[0]);
    set(ctx, 8, record + 0x438);
    write_word(ctx, AT(0x896f4), reg(ctx, AT(0x896f4), 26) + index * 8, x[8]);
    set(ctx, 20, index + 1);
    subtract(ctx, x[20], 10);
    ctx->result->rows++;
}

static void finish_layout(Context *ctx, U end) {
    U *x = ctx->state->x;
    page(ctx, AT(0x89948), 1);
    page(ctx, AT(0x89958), 2);
    translate(ctx, &shared_first);
    set(ctx, 8, x[0] + 0x4000);
    set(ctx, 9, AT(0xa4000));
    write_word(ctx, AT(0x899c0), x[9] + 0xeb0, x[8]);
    page(ctx, AT(0x899d0), 1);
    page(ctx, AT(0x899e0), 2);
    translate(ctx, &shared_second);
    set(ctx, 8, x[0] + 0x4000);
    set(ctx, 19, AT(0xa4000));
    write_word(ctx, AT(0x89a40), x[19] + 0xeb8, x[8]);
    page(ctx, AT(0x89a50), 1);
    set(ctx, 8, read_word(ctx, AT(0x89a54), reg(ctx, AT(0x89a54), 19) + 0xeb8, 8));
    set(ctx, 8, x[8] + 0x4000);
    set(ctx, 9, AT(0x59000));
    write_word(ctx, AT(0x89a60), x[9] + 0x2d0, x[8]);
    U flags = reg(ctx, AT(0x89a68), 21);
    set(ctx, 8, 0x200);
    U prior = read_word(ctx, AT(0x89a68), flags, 8);
    write_word(ctx, AT(0x89a68), flags, prior | 0x200);
    set(ctx, 8, prior);
    if (prior & 0x200)
        halt(ctx, 4, AT(0x89d0c), AT(0x89d0c), 0);
    static const unsigned pairs[][2] = {{29, 30}, {20, 19}, {22, 21}, {24, 23}, {26, 25}, {28, 27}};
    for (unsigned i = 0; i < 6; i++) {
        U pc = AT(0x89a70) + i * 4;
        U address = ctx->state->sp + 0xa0 - 16 * i;
        set(ctx, pairs[i][0], read_word(ctx, pc, address, 8));
        set(ctx, pairs[i][1], read_word(ctx, pc, address + 8, 8));
    }
    ctx->state->sp += 0xb0;
    U next = action(ctx, 18, AT(0x89a8c), 0xd65f0fff, x[30], ctx->state->sp);
    if (next != end)
        halt(ctx, 4, next, next, 0);
    ctx->result->stop = next;
    ctx->result->returned = 1;
}

static void execute(Context *ctx, U entry, U end) {
    if (setjmp(ctx->fault))
        return;
    if (!ctx->state->sp_known)
        halt(ctx, 5, entry, 31, 8);
    if (entry == AT(0x896c0)) {
        set(ctx, 20, 0);
        action(ctx, 13, AT(0x896c4), 0xd51cd058, reg(ctx, AT(0x896c4), 24), 0);
        set(ctx, 22, 0xe40);
        set(ctx, 23, AT(0x59000));
        set(ctx, 25, AT(0xa5a68));
        set(ctx, 26, AT(0x59280));
        page(ctx, AT(0x89710), 1);
        if (end == AT(0x89714)) {
            ctx->result->stop = end;
            return;
        }
    } else if (entry != AT(0x89714)) {
        halt(ctx, 4, entry, entry, 0);
    }
    if (reg(ctx, entry, 20) >= 10)
        halt(ctx, 4, entry, entry, 0);
    for (;;) {
        allocate_row(ctx);
        if (ctx->state->x[20] == 10)
            break;
        page(ctx, AT(0x89710), 1);
    }
    finish_layout(ctx, end);
}

int vm_sptm_cpu_stacks(const mapper_bus *bus, U base, U entry,
                       const sptm_boot_allocate_state *input, U end,
                       sptm_cpu_stacks_result *result, sptm_boot_allocate_state *out) {
    if (!bus || !input || !result || !out)
        return 4;
    memset(result, 0, sizeof(*result));
    *out = *input;
    Context ctx = {.bus = bus, .base = base, .state = out, .result = result};
    execute(&ctx, entry, end);
    return (int)result->status;
}
