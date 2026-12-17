/* Same translation unit intentionally reuses the original parser/helpers.
 * The only added boundary is a helper runtime input absent from the compact
 * semantic clock API. No value is fabricated for that input. */
#include "monitor_platform_clock.h"
#include "pmap_bootstrap_pe_clock.c"
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))

int vm_monitor_platform_clock(const unsigned char *tree, size_t bytes,
    uint64_t address, unsigned initialized, uint64_t soc_address,
    unsigned char *soc, unsigned char *clocks, const mapper_bus *bus,
    monitor_platform_clock_result *result)
{
    if (!tree || !soc || !clocks || !result) return -1;
    memset(result, 0, sizeof(*result));
    if (!initialized) goto done;

    /* Exact early phase of vm_boot_pe_clock, through its /cpus query.
     * All traversal, property validation and cursor geometry use the existing
     * static helpers above; both phases consume only the supplied byte size. */
    size_t arm_io = 0, cursor = 0;
    int found = find_arm_io(tree, bytes, &arm_io, &cursor);
    if (found < 0) return -2;
    store(soc, address + cursor);
    if (!found) goto done;
    result->clock.arm_io = address + arm_io;
    if (!le(soc + 0x10, 8)) {
        prop type, ranges;
        if (property(tree, bytes, arm_io, "device_type", &type) < 0) return -3;
        if (!type.data) {
            result->required_property = 1;
            return -3;
        }
        size_t available = bytes - (size_t)(type.data - tree), length = 0;
        while (length < available && type.data[length]) ++length;
        if (length == available) return -4;
        size_t copy = length < 31 ? length : 31;
        memcpy(soc + 0x18, type.data, copy);
        soc[0x18 + copy] = 0;
        store(soc + 0x10, soc_address + 0x18);
        if (property(tree, bytes, arm_io, "ranges", &ranges) < 0) return -3;
        if (!ranges.data || ranges.size < 16) {
            result->required_property = 2;
            return -3;
        }
        store(soc + 0x38, le(ranges.data + 8, 8));
    }
    if (!le(soc + 0x38, 8)) goto done;
    memset(clocks, 0, 0xc8);
    store(clocks + 0x48, 24000000);
    store(clocks, 100000000);
    store(clocks + 8, 400000000);

    mapper_word helper_input = 0;
    if (!bus || !bus->read ||
        !bus->read(bus->opaque, K(8700a7c), K(ab4d000), 8, &helper_input)) {
        result->status = 1;
        result->stop = K(8700a7c);
        result->missing = K(ab4d000);
        result->width = 8;
        return 1;
    }
    /* This continuation is available only when the caller really provides
     * the helper input. The original implementation owns all later clocks. */
    if (vm_boot_pe_clock(tree, bytes, address, initialized, soc_address,
                         soc, clocks, &result->clock) < 0) return -5;
done:
    result->returned = 1;
    result->stop = K(8702f64);
    return 0;
}
