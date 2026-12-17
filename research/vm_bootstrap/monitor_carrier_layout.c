#include "monitor_carrier_layout.h"
#include <string.h>
#ifdef VM_MONITOR_XNU_BOOT_HEADER
#include VM_MONITOR_XNU_BOOT_HEADER
#endif

static uint64_t little(const uint8_t *p, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}
static int field(size_t size, size_t offset, size_t width, struct monitor_carrier_layout *out)
{
    if (offset <= size && width <= size - offset) return 0;
    out->missing_offset = offset; out->missing_width = width;
    out->available = size > offset ? size - offset : 0;
    return 1;
}
int vm_monitor_carrier_layout(const uint8_t *raw, size_t size, struct monitor_carrier_layout *out)
{
    if (!out || (!raw && size)) return 2;
    memset(out, 0, sizeof(*out));
    if (field(size, 0, 2, out)) return 1;
    out->revision = little(raw, 2);
    if (out->revision > 3) return 2;
    out->command_offset = 108;
    out->command_capacity = out->revision <= 1 ? 256 : out->revision == 2 ? 608 : 1024;
    out->boot_flags_offset = 112 + out->command_capacity;
    out->mem_actual_offset = 120 + out->command_capacity;
    out->required_size = 128 + out->command_capacity;
    const size_t offsets[] = {2,4,8,16,24,32,40,48,56,64,72,80,88,92,96,104,108,
                             108 + out->command_capacity,112 + out->command_capacity,
                             120 + out->command_capacity};
    const size_t widths[] = {2,4,8,8,8,8,8,8,8,8,8,8,4,4,8,4,
                            out->command_capacity,4,8,8};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i)
        if (field(size, offsets[i], widths[i], out)) return 1;
    out->version = little(raw + 2, 2); out->first_word = little(raw, 8);
    out->virt_base = little(raw + 8, 8); out->phys_base = little(raw + 16, 8);
    out->mem_size = little(raw + 24, 8); out->top = little(raw + 32, 8);
    for (size_t i = 0; i < 6; ++i) out->video[i] = little(raw + 40 + i * 8, 8);
    out->machine_type = little(raw + 88, 4); out->devtree = little(raw + 96, 8);
    out->devtree_size = little(raw + 104, 4);
    out->command_length = 0;
    while (out->command_length < out->command_capacity && raw[108 + out->command_length])
        ++out->command_length;
    out->boot_flags = little(raw + out->boot_flags_offset, 8);
    out->mem_actual = little(raw + out->mem_actual_offset, 8);
    out->consumed = out->required_size;
    return 0;
}

static int read32(monitor_carrier_read read, void *context, uint64_t pc, uint64_t source,
                  uint64_t values[4], struct monitor_carrier_copy *out)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (!read(context, pc, source + i * 8, &values[i])) {
            out->stop = pc; out->missing = source + i * 8; out->width = 8; return 1;
        }
        ++out->reads;
    }
    return 0;
}
static int write32(monitor_carrier_write write, void *context, uint64_t pc, uint64_t destination,
                   const uint64_t values[4], struct monitor_carrier_copy *out)
{
    for (unsigned i = 0; i < 4; ++i) {
        if (!write(context, pc, destination + i * 8, values[i])) {
            out->stop = pc; out->missing = destination + i * 8; out->width = 8; return 2;
        }
        ++out->writes; out->store_bytes += 8;
    }
    return 0;
}
int vm_monitor_carrier_copy(monitor_carrier_read read, monitor_carrier_write write, void *context,
                            uint64_t base, uint64_t source, uint64_t destination,
                            uint64_t requested, struct monitor_carrier_copy *out)
{
    uint64_t first[4], current[4], last[4], aligned, offset, remaining, before;
    int status;
    if (!out) return 3;
    memset(out, 0, sizeof(*out));
    if (!read || !write || requested < 64 || requested >= 4096 ||
        source > UINT64_MAX - requested || destination > UINT64_MAX - requested ||
        destination - source < requested || source - destination < requested) return 3;
    aligned = (destination + 32) & ~UINT64_C(31);
    offset = aligned - destination;
    status = read32(read, context, base + 0x6bbc4, source, first, out);
    if (status) return status;
    source += offset;
    status = read32(read, context, base + 0x6bbd0, source, current, out);
    if (status) return status;
    source += 32; requested -= offset;
    status = write32(write, context, base + 0x6bbdc, destination, first, out);
    if (status) return status;
    remaining = requested - 64;
    if (requested > 64) {
        do {
            status = write32(write, context, base + 0x6bbe8, aligned, current, out);
            if (status) return status;
            aligned += 32;
            status = read32(read, context, base + 0x6bbf0, source, current, out);
            if (status) return status;
            source += 32; before = remaining; remaining -= 32;
        } while (before > 32);
    }
    source += remaining;
    status = read32(read, context, base + 0x6bc04, source, last, out);
    if (status) return status;
    status = write32(write, context, base + 0x6bc08, aligned, current, out);
    if (status) return status;
    aligned += remaining;
    status = write32(write, context, base + 0x6bc10, aligned + 32, last, out);
    if (status) return status;
    out->stop = base + 0x6bc14; /* Before the return instruction. */
    return 0;
}

#ifdef VM_MONITOR_XNU_BOOT_HEADER
void vm_monitor_carrier_xnu_layout(uint64_t out[13])
{
    out[0] = sizeof(boot_args); out[1] = offsetof(boot_args, CommandLine);
    out[2] = sizeof(((boot_args *)0)->CommandLine);
    out[3] = offsetof(boot_args, bootFlags); out[4] = offsetof(boot_args, memSizeActual);
    out[5] = offsetof(boot_args, virtBase); out[6] = offsetof(boot_args, deviceTreeP);
    out[7] = kBootArgsRevision; out[8] = kBootArgsRevision2;
    out[9] = kBootArgsVersion1; out[10] = kBootArgsVersion2;
    out[11] = sizeof(unsigned long); out[12] = sizeof(void *);
}
#endif
