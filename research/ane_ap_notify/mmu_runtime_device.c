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
    device_word loaded;
    r->stop = pc;
    if (!d->read(d->opaque, pc, address, width, &loaded)) {
        r->status = DEVICE_MISSING_READ;
        r->missing = address;
        r->missing_size = width;
        return 0;
    }
    if (width == 1) loaded &= UINT64_C(0xff);
    if (width == 4) loaded &= UINT64_C(0xffffffff);
    *value = loaded;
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

static int device_continue(device_word entry_pc,
                           const device_word registers[31],
                           device_read_fn read, device_write_fn write,
                           void *opaque, device_result *result,
                           int entry_witness)
{
    Device d = {read, write, opaque, result};
    device_word object, witness, retained[31];
    device_word *x;
    if (!result) return DEVICE_INVALID_ARGUMENT;
    /* A caller may reuse its last result as both the input and output. */
    if (registers) memcpy(retained, registers, sizeof(retained));
    memset(result, 0, sizeof(*result));
    result->stop = entry_pc;
    if (registers)
        memcpy(result->registers, retained, sizeof(retained));
    if (!registers || ((!read || !write) && entry_pc != 0x99ed0)) {
        result->status = DEVICE_INVALID_ARGUMENT;
        return (int)result->status;
    }
    x = result->registers;
    object = x[0];

    switch (entry_pc) {
    case 0x99e68:
        /* The legacy entry alone witnesses the already-loaded W9. A failed
         * first Device LDR resumes here without reading its producer again. */
        if (entry_witness) {
            if (!load(&d, 0x99e64, object + 0x20, 4, &witness)) goto stopped;
            if ((uint32_t)x[9] != witness) {
                result->status = DEVICE_ENTRY_FIELD_MISMATCH;
                result->stop = UINT64_C(0x99e68);
                goto stopped;
            }
        }
        goto pc_99e68;
    case 0x99e70: goto pc_99e70;
    case 0x99e74: goto pc_99e74;
    case 0x99e78: goto pc_99e78;
    case 0x99e7c: goto pc_99e7c;
    case 0x99e88: goto pc_99e88;
    case 0x99e8c: goto pc_99e8c;
    case 0x99e90: goto pc_99e90;
    case 0x99e94: goto pc_99e94;
    case 0x99e9c: goto pc_99e9c;
    case 0x99ea0: goto pc_99ea0;
    case 0x99ea4: goto pc_99ea4;
    case 0x99ea8: goto pc_99ea8;
    case 0x99eb8: goto pc_99eb8;
    case 0x99ebc: goto pc_99ebc;
    case 0x99ec4: goto pc_99ec4;
    case 0x99ecc: goto pc_99ecc;
    case 0x99ed0: goto pc_99ed0;
    default:
        result->status = DEVICE_INVALID_ARGUMENT;
        goto stopped;
    }

pc_99e68:
    if (!load(&d, 0x99e68, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] = (x[10] & ~UINT64_C(0xff00)) |
            ((x[9] & UINT64_C(0xff)) << 8);
pc_99e70:
    if (!store(&d, 0x99e70, x[8] + 0x40, x[10])) goto stopped;

pc_99e74:
    if (!load(&d, 0x99e74, object + 8, 8, &x[8])) goto stopped;
pc_99e78:
    if (!load(&d, 0x99e78, object + 0x24, 1, &x[9])) goto stopped;
pc_99e7c:
    if (!load(&d, 0x99e7c, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] &= UINT64_C(0xfffffffe);
    x[9] = x[10] | x[9];
pc_99e88:
    if (!store(&d, 0x99e88, x[8] + 0x40, x[9])) goto stopped;

pc_99e8c:
    if (!load(&d, 0x99e8c, object + 8, 8, &x[8])) goto stopped;
pc_99e90:
    if (!load(&d, 0x99e90, object + 0x28, 4, &x[9])) goto stopped;
pc_99e94:
    if (!load(&d, 0x99e94, x[8] + 0x40, 4, &x[10])) goto stopped;
    x[10] = (x[10] & ~UINT64_C(0xf0000)) |
            ((x[9] & UINT64_C(0xf)) << 16);
pc_99e9c:
    if (!store(&d, 0x99e9c, x[8] + 0x40, x[10])) goto stopped;

pc_99ea0:
    if (!load(&d, 0x99ea0, object + 8, 8, &x[8])) goto stopped;
pc_99ea4:
    if (!load(&d, 0x99ea4, object + 0x2d, 1, &x[9])) goto stopped;
pc_99ea8:
    if (!load(&d, 0x99ea8, x[8] + 0x400, 4, &x[10])) goto stopped;
    x[10] &= UINT64_C(0xfffffbff);
    x[9] = (uint32_t)(x[10] | (x[9] << 10));
    x[10] = 1;
pc_99eb8:
    if (!store(&d, 0x99eb8, x[8] + 0x400, x[9])) goto stopped;

pc_99ebc:
    if (!load(&d, 0x99ebc, object + 8, 8, &x[8])) goto stopped;
    x[10] = UINT64_C(0x60000001);
pc_99ec4:
    if (!load(&d, 0x99ec4, x[8] + 0x80c, 4, &x[9])) goto stopped;
    x[9] |= x[10];
pc_99ecc:
    if (!store(&d, 0x99ecc, x[8] + 0x80c, x[9])) goto stopped;

pc_99ed0:
    result->stop = x[30];
    result->status = DEVICE_RETURNED;
stopped:
    return (int)result->status;
}

int runtime_device_reference(const device_word registers[31],
                             device_read_fn read, device_write_fn write,
                             void *opaque, device_result *result)
{
    return device_continue(0x99e68, registers, read, write, opaque, result, 1);
}

int runtime_device_resume_reference(device_word entry_pc,
                                    const device_word registers[31],
                                    device_read_fn read, device_write_fn write,
                                    void *opaque, device_result *result)
{
    return device_continue(entry_pc, registers, read, write, opaque, result, 0);
}
