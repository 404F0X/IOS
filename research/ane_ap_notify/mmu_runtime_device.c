/* Independent register-configuration algorithm, actual99e68..99ed0.
 * No register reset value, write completion, readback or MMIO side effect
 * is inferred here. Every Device LDR issues a distinct callback. */
#include "mmu_runtime_device.h"
#include <string.h>

typedef struct {
    device_read_fn read;
    device_write_fn write;
    void *opaque;
    device_result *result;
} Device;

static int load(Device *d, device_word pc, device_word address,
                unsigned width, device_word *value)
{
    device_result *r = d->result;
    r->stop = pc;
    if (!d->read(d->opaque, pc, address, width, value)) {
        r->status = DEVICE_MISSING_READ;
        r->missing = address;
        r->missing_size = width;
        return 0;
    }
    if (width == 1) *value &= UINT64_C(0xff);
    if (width == 4) *value &= UINT64_C(0xffffffff);
    ++r->reads;
    return 1;
}

static int store(Device *d, device_word pc, device_word address,
                 device_word value)
{
    device_result *r = d->result;
    r->stop = pc;
    if (!d->write(d->opaque, pc, address, 4,
                  value & UINT64_C(0xffffffff))) {
        r->status = DEVICE_MISSING_WRITE;
        r->missing = address;
        r->missing_size = 4;
        return 0;
    }
    ++r->writes;
    return 1;
}

int runtime_device_reference(const device_word registers[31],
                             device_read_fn read, device_write_fn write,
                             void *opaque, device_result *result)
{
    Device d = {read, write, opaque, result};
    device_word object, witness;
    device_word *x;
    if (!result) return DEVICE_INVALID_ARGUMENT;
    memset(result, 0, sizeof(*result));
    result->stop = UINT64_C(0x99e68);
    if (!registers || !read || !write) {
        result->status = DEVICE_INVALID_ARGUMENT;
        return (int)result->status;
    }
    memcpy(result->registers, registers, sizeof(result->registers));
    x = result->registers;
    object = x[0];

    /* W9 was produced immediately before the saved first Device LDR.
     * Verify its current object source rather than embed a field constant. */
    if (!load(&d, 0x99e64, object + 0x20, 4, &witness)) goto stopped;
    if ((uint32_t)x[9] != witness) {
        result->status = DEVICE_ENTRY_FIELD_MISMATCH;
        result->stop = UINT64_C(0x99e68);
        goto stopped;
    }

    if (!load(&d, 0x99e68, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] = (x[10] & ~UINT64_C(0xff00)) |
            ((x[9] & UINT64_C(0xff)) << 8);
    if (!store(&d, 0x99e70, x[8] + 0x40, x[10])) goto stopped;

    if (!load(&d, 0x99e74, object + 8, 8, &x[8])) goto stopped;
    if (!load(&d, 0x99e78, object + 0x24, 1, &x[9])) goto stopped;
    if (!load(&d, 0x99e7c, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] &= UINT64_C(0xfffffffe);
    x[9] = x[10] | x[9];
    if (!store(&d, 0x99e88, x[8] + 0x40, x[9])) goto stopped;

    if (!load(&d, 0x99e8c, object + 8, 8, &x[8])) goto stopped;
    if (!load(&d, 0x99e90, object + 0x28, 4, &x[9])) goto stopped;
    if (!load(&d, 0x99e94, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] = (x[10] & ~UINT64_C(0xf0000)) |
            ((x[9] & UINT64_C(0xf)) << 16);
    if (!store(&d, 0x99e9c, x[8] + 0x40, x[10])) goto stopped;

    if (!load(&d, 0x99ea0, object + 8, 8, &x[8])) goto stopped;
    if (!load(&d, 0x99ea4, object + 0x2d, 1, &x[9])) goto stopped;
    if (!load(&d, 0x99ea8, x[8] + 0x400, 4, &x[10])) goto stopped;
    x[10] &= UINT64_C(0xfffffbff);
    x[9] = (uint32_t)(x[10] | (x[9] << 10));
    x[10] = 1;
    if (!store(&d, 0x99eb8, x[8] + 0x400, x[9])) goto stopped;

    if (!load(&d, 0x99ebc, object + 8, 8, &x[8])) goto stopped;
    x[10] = UINT64_C(0x60000001);
    if (!load(&d, 0x99ec4, x[8] + 0x80c, 4, &x[9])) goto stopped;
    x[9] |= x[10];
    if (!store(&d, 0x99ecc, x[8] + 0x80c, x[9])) goto stopped;

    result->stop = x[30];
    result->status = DEVICE_RETURNED;
stopped:
    return (int)result->status;
}
