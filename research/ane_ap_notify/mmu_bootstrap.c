/* Independent readable model of H16 RTKit bootstrap 0x278..0x688.
 *
 * Scope: 40-bit virtual addresses, mode1, CPU0, cold SCTLR=0.  A 16KiB
 * translation table has 2048 entries; the three index shifts are36/25/14.
 * The two physical table pages occupy data_delta+[0xf0000,0xf8000).
 * The16-entry root occupies the final128 bytes of the middle table.  This
 * deliberate overlap supplies the recursive mapping, not extra storage.
 *
 * All addresses here are target values, never dereferenced host pointers.
 * tables is caller-owned storage for4096 uint64_t entries (32KiB).
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ANE_PAGE_BYTES UINT64_C(0x4000)
#define ANE_TABLE_ENTRIES ((size_t)2048)
#define ANE_BUFFER_ENTRIES ((size_t)4096)
#define ANE_ROOT_ENTRIES UINT64_C(16)
#define ANE_RECURSIVE_INDEX (UINT64_C(2048) - ANE_ROOT_ENTRIES)
#define ANE_BUFFER_OFFSET UINT64_C(0xf0000)
#define ANE_BUFFER_BYTES UINT64_C(0x8000)

/* UBFX/BFI at0x4c0/0x4c4 and0x77c/0x780: bits14..41 inclusive. */
#define ANE_OUTPUT_ADDRESS_MASK UINT64_C(0x000003ffffffc000)
#define ANE_CODE_FLAGS UINT64_C(0x483)
#define ANE_DATA_FLAGS UINT64_C(0x0060000000000403)
#define ANE_TABLE_FLAGS UINT64_C(0x403)

/* target0x43c..0x4d8, before the MMU transition. */
void
ane_bootstrap_initial_tables(uint64_t code_base, uint64_t data_delta,
                             uint64_t *tables)
{
    const uint64_t buffer = data_delta + ANE_BUFFER_OFFSET;
    const uint64_t end = buffer + ANE_BUFFER_BYTES;
    const uint64_t middle = end - ANE_PAGE_BYTES;
    uint64_t *const middle_entries = tables + ANE_TABLE_ENTRIES;
    uint64_t *const root = middle_entries + ANE_RECURSIVE_INDEX;

    memset(tables, 0, ANE_BUFFER_ENTRIES * sizeof(*tables));
    /* The original table-pointer instructions ADD flags to aligned addresses;
     * no output-address mask is applied to these table descriptors. */
    root[0] = middle + ANE_TABLE_FLAGS;
    middle_entries[0] = buffer + ANE_TABLE_FLAGS;
    tables[0] = (code_base & ANE_OUTPUT_ADDRESS_MASK) | ANE_CODE_FLAGS;
    /* Original0x4d0 increments the complete encoded descriptor. */
    tables[1] = tables[0] + ANE_PAGE_BYTES;
}

/* The original0x75c range mapper uses an exclusive byte end.  Its first PA
 * is encoded once with UBFX/BFI, then its descriptor is incremented per page.
 * The represented ranges fit in the first leaf page.  No recursive/root
 * entry in the second physical page is written by this mapper. */
static void
map_leaf_range(uint64_t virtual_start, uint64_t virtual_end,
               uint64_t physical_start, uint64_t flags, uint64_t *tables)
{
    const uint64_t first = virtual_start / ANE_PAGE_BYTES;
    const uint64_t last = (virtual_end - UINT64_C(1)) / ANE_PAGE_BYTES;
    uint64_t descriptor = (physical_start & ANE_OUTPUT_ADDRESS_MASK) | flags;

    for (uint64_t page = first; page <= last; ++page) {
        tables[page] = descriptor;
        descriptor += ANE_PAGE_BYTES;
    }
}

/* outputs[14]: MAIR,TCR,TTBR0,SCTLR,linearPTEview,rootview,SP,
 *              arg0delta,arg1root,arg2linear,arg3tablebytes,arg4virtualbase,
 *              arg5boottoken,arg6zero.
 * Return0 on success; -1 means a required host output pointer is NULL.
 * The interface fixes bits40/mode1/CPU0/coldSCTLR0 rather than guessing any
 * other boot mode or hardware state.  Python independently checks executable
 * fetch consistency when code_base differs from virtual base0.
 */
int
ane_bootstrap_reference(uint64_t code_base, uint64_t data_delta,
                        unsigned parange, uint64_t stack_base,
                        uint64_t stack_size, uint64_t boot_token,
                        uint64_t *tables, uint64_t *outputs)
{
    const uint64_t linear = ANE_RECURSIVE_INDEX << 25;
    const uint64_t middle_view = linear + (ANE_RECURSIVE_INDEX << 14);
    const uint64_t root_view = middle_view + ANE_RECURSIVE_INDEX * UINT64_C(8);

    if (tables == NULL || outputs == NULL) {
        return -1;
    }

    ane_bootstrap_initial_tables(code_base, data_delta, tables);
    /* Bootstrap page0 remains mapped.  Original0x630 maps the remaining
     * text, then0x644 maps data through its final partial16KiB page. */
    map_leaf_range(ANE_PAGE_BYTES, UINT64_C(0xd1d68),
                   code_base + ANE_PAGE_BYTES, ANE_CODE_FLAGS, tables);
    map_leaf_range(UINT64_C(0xd4000), UINT64_C(0x50c0d0),
                   data_delta + UINT64_C(0xd4000), ANE_DATA_FLAGS, tables);

    /* Literal0x690 bytes: ff00f44f00ff0000, little-endian. */
    outputs[0] = UINT64_C(0x0000ff004ff400ff);
    /* Literal0x6a0 OR mode1/40-bit configuration, then BFI PARange[2:0]. */
    outputs[1] = UINT64_C(0x40008000) | UINT64_C(0x800118)
               | ((uint64_t)(parange & 7U) << 32);
    outputs[2] = data_delta + ANE_BUFFER_OFFSET + ANE_BUFFER_BYTES
               - ANE_ROOT_ENTRIES * UINT64_C(8);
    outputs[3] = UINT64_C(0x881005);
    outputs[4] = linear;
    outputs[5] = root_view;
    outputs[6] = stack_base + stack_size; /* CPU0: stack_size*(0+1). */
    outputs[7] = data_delta;
    outputs[8] = root_view;
    outputs[9] = linear;
    outputs[10] = ANE_BUFFER_BYTES;
    outputs[11] = UINT64_C(0);
    outputs[12] = boot_token;
    outputs[13] = UINT64_C(0);
    return 0;
}
