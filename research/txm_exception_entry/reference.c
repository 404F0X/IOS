/* Independent finite QEMU-v9.2 A64 exception + m1n1 guarded-bank projection.
 * This oracle consumes the actual SVC trap's next-PC reported by Unicorn.
 */
#include <stdint.h>
typedef struct { uint64_t pc, sp, pstate, spsr, elr, esr, aspsr; } Entry;
int lab_entry(uint32_t instruction, uint64_t next_pc, uint64_t saved,
              uint64_t vbar, uint64_t monitor_sp, uint64_t sctlr,
              uint64_t old_aspsr, Entry *out)
{
    if (instruction != UINT32_C(0xd4000001) || (saved & 31)) return 1;
    uint64_t status = 5 | 960;
    if ((saved & UINT64_C(0x400000)) || !(sctlr & UINT64_C(0x800000)))
        status |= UINT64_C(0x400000);
    if (sctlr & (UINT64_C(1) << 44)) status |= 4096;
    *out = (Entry){vbar + 1024, monitor_sp, status, saved, next_pc,
                   UINT64_C(0x56000000) | ((instruction >> 5) & 65535), old_aspsr | 1};
    return 0;
}
