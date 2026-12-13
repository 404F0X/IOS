/* Independent loader interpretation for the normal 21G93 startup table.
 * dyld_chained_ptr_64_kernel_cache_rebase: target:30, cacheLevel:2,
 * diversity:16, addrDiv:1, key:2, next:12, isAuth:1.
 * The chain's next field locates another fixup; it is not pointer data.
 * Every normal func is IA, addrDiv=0, diversity=0x2abe. The independent
 * record traversal reads raw KC words, not a decoded or sorted table. */
#include "pmap_bootstrap_startup_table.h"
#include <string.h>

enum { RECORD_BYTES = 24, RECORD_COUNT = 2782, TABLE_BYTES = 66768 };

static uint64_t read64(const unsigned char *p)
{
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static void write64(unsigned char *p, uint64_t v)
{
    for (unsigned i = 0; i < 8; ++i) p[i] = (unsigned char)(v >> (8 * i));
}

static int decode(uint64_t word, uint64_t base, unsigned authenticated,
                  uint64_t *target, uint64_t *modifier)
{
    unsigned cache_level = (unsigned)((word >> 30) & 3);
    unsigned diversity = (unsigned)((word >> 32) & 0xffff);
    unsigned address_diversity = (unsigned)((word >> 48) & 1);
    unsigned key = (unsigned)((word >> 49) & 3);
    unsigned auth = (unsigned)(word >> 63);
    if (!word || cache_level || auth != authenticated || key ||
        address_diversity || diversity != (authenticated ? 0x2abe : 0))
        return -1;
    uint64_t offset = word & UINT64_C(0x3fffffff);
    if (base > UINT64_MAX - offset) return -1;
    *target = base + offset;
    *modifier = diversity;
    return 0;
}

int vm_boot_startup_table(const unsigned char *raw, size_t bytes,
                          uint64_t cache_base, vm_boot_startup_sign sign,
                          void *context, unsigned char *out,
                          vm_boot_startup_table_result *result)
{
    if (!raw || !out || !result || !sign || bytes != TABLE_BYTES) return -1;
    memset(result, 0, sizeof(*result));
    result->failed_offset = UINT64_MAX;
    memmove(out, raw, bytes);
    for (size_t i = 0; i < RECORD_COUNT; ++i) {
        size_t at = i * RECORD_BYTES;
        uint64_t pointer, modifier, value;
        result->failed_offset = at + 8;
        if (decode(read64(raw + at + 8), cache_base, 1, &pointer, &modifier))
            return -2;
        ++result->sign_requests;
        if (!sign(context, pointer, modifier, &value)) return -3;
        write64(out + at + 8, value);
        ++result->functions;
        result->failed_offset = at + 16;
        uint64_t argument = read64(raw + at + 16);
        if (argument) {
            if (decode(argument, cache_base, 0, &pointer, &modifier)) return -2;
            write64(out + at + 16, pointer);
            ++result->arguments;
        } else {
            write64(out + at + 16, 0);
            ++result->null_arguments;
        }
        ++result->records;
    }
    result->failed_offset = UINT64_MAX;
    return 0;
}

int vm_boot_startup_cursor(const unsigned char raw[8], uint64_t cache_base,
                           uint64_t *value)
{
    uint64_t ignored;
    if (!raw || !value) return -1;
    return decode(read64(raw), cache_base, 0, value, &ignored);
}
