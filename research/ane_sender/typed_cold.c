/* Readable semantics for the new cold AP component, not an allocator stub. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "initializer_registry_thread.c"
#include "initializer_registry_topology.c"

/* cpu_data_init's target-selected BootCpuData fields. All unspecified bytes
 * retain their actual initial-image value. machine_set_current_thread follows.
 */
void cold_cpu_data(unsigned char cpu[0x430], const unsigned char literal[16],
                   uint16_t number, uint64_t current_thread)
{
    u16(cpu, number);
    u16(cpu+2, 0);                         /* cpu_flags */
    u64(cpu+0xc8, 0); u32(cpu+0x44, 0);
    memset(cpu+0x48, 0, 16);
    u64(cpu+0x108, UINT64_MAX);
    u64(cpu+0x158, UINT64_C(0xfffffe000ab28000));
    u64(cpu+0x160, 0);
    u64(cpu+0x98, 0); memset(cpu+0xa0, 0, 16);
    u32(cpu+0xc0, 0); memset(cpu+0xb0, 0, 16);
    u64(cpu+0x1b8, 0); u32(cpu+0x1c4, 0); u32(cpu+0x1c0, 0);
    u32(cpu+0x40, UINT32_C(0x80000000));
    memset(cpu+0x80, 0, 16); u64(cpu+0x90, 0);
    memset(cpu+0x70, 0, 16);
    u32(cpu+0x1d4, UINT32_C(0x50535553)); /* sleep token "SUSP" */
    memset(cpu+0x1d8, 0, 16);
    memset(cpu+0x178, 0, 16); memset(cpu+0x188, 0, 16);
    memset(cpu+0x198, 0, 32);
    u32(cpu+0x2d8, UINT32_MAX); u64(cpu+0x2e8, 0);
    u32(cpu+0x2f0, 0); u64(cpu+0x2f8, 0);
    memset(cpu+0x1e8, 0, 16); memcpy(cpu+0x1f8, literal, 16);
    u64(cpu+0x28, current_thread);
}

/* Empty LAB command line is parsing input, never a physical-memory value.
 * Failure is propagated before any zone sizing/publication can take place.
 * The actual target's empty-command branch first needs sane_size at 8732114.
 */
typedef int (*cold_read)(uint64_t address, unsigned char *bytes, size_t width);
int cold_zone_map_empty_prefix(cold_read read, uint64_t *missing,
                               uint64_t *pages_wired, uint64_t *range_min)
{
    unsigned char bytes[8]; uint64_t bootargs=0, sane=0;
    const uint64_t bootargs_field=UINT64_C(0xfffffe0007ad5568);
    if(!read(bootargs_field, bytes, 8)){*missing=bootargs_field;return 1;}
    bootargs=le(bytes,8);
    if(!read(bootargs+0x6c,bytes,1)){*missing=bootargs+0x6c;return 1;}
    if(bytes[0])return 2; /* separate, unsupported nonempty component input */
    const uint64_t sane_field=UINT64_C(0xfffffe000ab9a148);
    if(!read(sane_field,bytes,8)){*missing=sane_field;return 1;}
    sane=le(bytes,8);
    /* This experiment supplies no physical size: the remaining function is
     * intentionally outside this readable prefix's executable contract. */
    (void)sane; (void)pages_wired; (void)range_min;
    return 3;
}
