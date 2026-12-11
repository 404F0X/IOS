/* Readable model of RTKit's translation-root geometry and invalid-entry fill.
 * Target UUID ccdf9835-1b7b-3e14-b2f9-a57ed24f0167. All addresses are guest
 * values. This initializes software tables; it does not enable an MMU. */
#include <stdint.h>
#include <string.h>

static void store64(unsigned char *p, unsigned offset, uint64_t v)
{
    memcpy(p + offset, &v, sizeof(v));
}

void ane_mmu_entries(uint64_t *out, uint64_t count, uint64_t base,
                     uint64_t attributes, unsigned stride, unsigned page_shift)
{
    const uint64_t physical_mask = ((UINT64_C(1) << 42) - 1)
                               & ~((UINT64_C(1) << page_shift) - 1);
    const uint64_t control = attributes & UINT64_C(0xfff0000000000fff);
    const uint64_t first = base & physical_mask;
    for (uint64_t n = 0; n < count; ++n) {
        uint64_t address = first == physical_mask ? physical_mask
                         : (first + (n << (stride & 63))) & physical_mask;
        out[n] = address | control;
    }
}

/* pool = {base, capacity, used}; context remains partially untouched on failure.
 * Returns 1 at the target's allocation diagnostic, 0 on a completed root. */
int ane_mmu_root(unsigned char *context, uint64_t pool[3], uint64_t *table,
                 uint64_t static_root, uint64_t virtual_base, unsigned bits,
                 unsigned page_shift, unsigned index_bits, uint64_t *entries)
{
    uint64_t root;
    unsigned stride;
    if (bits > page_shift + 2 * index_bits) {
        root = static_root;
        stride = page_shift + 2 * index_bits;
        *entries = UINT64_C(1) << ((bits - stride) & 31);
    } else {
        root = pool[2] < pool[1]
             ? pool[0] + (pool[2]++ << index_bits) * 8 : 0;
        stride = page_shift + index_bits;
        *entries = root ? UINT64_C(1) << (index_bits & 63) : 0;
    }
    store64(context, 0, root);
    store64(context, 8, stride);
    if (!root)
        return 1;
    store64(context, 16, virtual_base >> (page_shift & 63));
    store64(context, 24, UINT32_C(1) << ((bits - page_shift) & 31));
    ane_mmu_entries(table, *entries, virtual_base, 0, stride, page_shift);
    return 0;
}
