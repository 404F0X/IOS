/* Readable AP boot-thread / early SMR semantics. No RTKit or scheduler stub. */
#include <stdint.h>
#include <string.h>

static void u16(unsigned char *p, uint16_t v) { memcpy(p, &v, 2); }
static void u32(unsigned char *p, uint32_t v) { memcpy(p, &v, 4); }
static void u64(unsigned char *p, uint64_t v) { memcpy(p, &v, 8); }

void ap_boot_thread(const unsigned char template_bytes[0x578],
    uint64_t cpu_address, unsigned char thread[0x578])
{
    memcpy(thread, template_bytes, 0x578);
    memset(thread + 0x2f8, 0, 16);
    u16(thread + 0x1ec, 0x5f);
    u32(thread + 0x4a0, 0xfffff);
    u64(thread + 0x198, 0);
    u64(thread + 0x1a0, cpu_address);
    u32(thread + 0x1a8, 0);
}

uint64_t ap_smr_early_percpu(uint64_t domain_address, int16_t cpu_number)
{
    return domain_address + 0x20 - (uint64_t)((int64_t)cpu_number * 128);
}

void ap_smr_enter(uint32_t *preemption_count, uint64_t write_sequence,
    uint64_t *cpu_read_sequence)
{
    ++*preemption_count;
    *cpu_read_sequence = write_sequence;
    /* Target follows the stores with DMB ISH. */
}
