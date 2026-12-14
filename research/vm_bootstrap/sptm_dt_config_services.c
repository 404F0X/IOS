#include "sptm_dt_config_services.h"
#include "sptm_amcc_register_records.h"
#include "sptm_ctrr_finalize_setup.h"
#include "sptm_format_decimal.h"
#include "sptm_main_bootargs.h"
#include <string.h>

typedef mapper_word U;
#define BIT(n) (UINT64_C(1) << (n))

static int forward_read(void *opaque, U pc, U address, unsigned size, U *value) {
    const mapper_bus *bus = opaque;
    return bus->read && bus->read(bus->opaque, pc, address, size, value);
}

static int forward_write(void *opaque, U pc, U address, unsigned size, U value) {
    const mapper_bus *bus = opaque;
    return bus->write && bus->write(bus->opaque, pc, address, size, value);
}

static int forward_action(void *opaque, unsigned kind, U pc, U operand, U *value) {
    const mapper_bus *bus = opaque;
    /* The bootargs ABI calls RETAB action 19. The DT ABI calls it 18. */
    return bus->action && bus->action(bus->opaque, kind == 19 ? 18 : kind, pc, operand, value);
}

int vm_sptm_dt_copy_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    if (!result || !out) return 4;
    *result = (sptm_io_ranges_result){.stop = base + 0x6dc30};
    if (!bus || !input) {
        result->missing = result->stop;
        result->status = 4;
        return 4;
    }
    *out = *input;
    /* Reject an incomplete call frame at the service boundary. The length
     * check alone can stop an oversized request before any pointer use. */
    const unsigned required[] = {2, 3, 30, 31, 0, 1};
    for (unsigned i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        if (i == 2 && input->x[2] > input->x[3]) break;
        unsigned n = required[i];
        if (n == 31 ? input->sp_known : (input->known_mask & BIT(n))) continue;
        result->status = 5;
        result->missing = n;
        result->width = 8;
        return 5;
    }

    mapper_bus local = {.opaque = (void *)bus, .read = forward_read,
                        .write = forward_write, .action = forward_action};
    sptm_main_bootargs_result moved;
    U count = input->x[2];
    U capacity = input->x[3];
    vm_sptm_memmove_at_reference(&local, base, base + 0x6dc30, input->x, NULL,
        input->sp, input->nzcv, input->x[30], 8, NULL, NULL, &moved);
    *result = (sptm_io_ranges_result){
        .pending = moved.pending, .value = moved.value, .stop = moved.stop,
        .missing = moved.missing, .width = moved.width, .reads = moved.reads,
        .writes = moved.writes, .actions = moved.actions,
        .status = moved.status, .returned = moved.returned
    };
    memcpy(out->x, moved.x, sizeof(out->x));
    out->sp = moved.sp;
    out->nzcv = moved.nzcv;
    out->nzcv_known = 1;
    if (count <= capacity) out->known_mask |= BIT(16);
    if (moved.returned) {
        if (count >= 64) out->known_mask |= BIT(4) | BIT(5);
        else if (count) out->known_mask |= BIT(6);
    }
    return (int)moved.status;
}

static const sptm_amcc_register_services record_services = {
    .lookup = vm_sptm_io_lookup_state_reference,
    .property = vm_sptm_io_property_state_reference,
    .format = vm_sptm_format_decimal_reference
};

static int parse_register(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    return vm_sptm_register_record_with_services_reference(
        bus, base, input, &record_services, result, out);
}

static int parse_child(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    sptm_amcc_register_services services = record_services;
    services.register_record = parse_register;
    return vm_sptm_amcc_ctrr_record_with_services_reference(
        bus, base, input, &services, result, out);
}

int vm_sptm_dt_config_reference(const mapper_bus *bus, U base,
    const sptm_boot_allocate_state *input, sptm_io_ranges_result *result,
    sptm_boot_allocate_state *out) {
    const sptm_ctrr_finalize_setup_services services = {
        .lookup = vm_sptm_io_lookup_state_reference,
        .property = vm_sptm_io_property_state_reference,
        .copy = vm_sptm_dt_copy_reference,
        .register_record = parse_register,
        .ctrr_record = parse_child
    };
    return vm_sptm_ctrr_finalize_setup_all_services_reference(
        bus, base, input, &services, result, out);
}
