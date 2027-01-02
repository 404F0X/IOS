#include <stdint.h>
#include <string.h>

/* Protection-slot projection of pinned m1n1 sprr_init_cpu.  No device reads. */
struct acc_bank { uint64_t control[6], range[6][2]; };
void ctrr_control_init(struct acc_bank *bank, const uint64_t *produced_ranges)
{
    memset(bank, 0, sizeof(*bank));
    bank->control[0] = bank->control[1] = UINT64_C(0x8000000000000001);
    bank->control[2] = UINT64_C(0xc000000000aa019a);
    bank->control[3] = UINT64_C(0xc0000000009a02aa);
    bank->control[4] = UINT64_C(0xc000000000aa026a);
    bank->control[5] = UINT64_C(0xc000000000aa02a9);
    for (unsigned i=0; i<6; i++)
        for (unsigned j=0; j<2; j++)
            bank->range[i][j] = produced_ranges[i*2+j] & ~UINT64_C(0xfff);
}
int ctrr_control_read(const struct acc_bank *bank, unsigned group,
                      unsigned field, uint64_t *value)
{
    if (group >= 6 || field >= 3) return -1;
    *value = field ? bank->range[group][field-1] : bank->control[group];
    return 0;
}
/* Readable meaning of the six real comparisons; ends before PMU/control MSR. */
int ctrr_control_validate(const struct acc_bank *bank, const uint64_t *bounds)
{
    const uint64_t required[6] = {
        UINT64_C(0x8000000000000001), UINT64_C(0x8000000000000001),
        UINT64_C(0xc000000000aa019a), UINT64_C(0xc0000000009a02aa),
        UINT64_C(0xc000000000aa026a), UINT64_C(0xc000000000aa02a9)};
    for (unsigned i=0; i<6; i++) {
        if (bank->control[i] != required[i]) return (int)i*3;
        if (bank->range[i][0] != bounds[i*2]) return (int)i*3+1;
        if (bank->range[i][1] != (bounds[i*2+1]&~UINT64_C(0xfff))) return (int)i*3+2;
    }
    return 18;
}
