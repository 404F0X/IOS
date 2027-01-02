/* Hand-written normal single-virtual-range component, 21G93 ARM64 layout.
 *
 * vm_map.c:18929-18966,22092-22124: the map uses the kernel's 16-KiB pages,
 * so its range query returns the rounded byte coverage without a copy map.
 * IOMemoryDescriptor.cpp:2255-2322: accumulate length/pages, then request
 * computeDataSize(pages, count * 2). The target layout has a 48-byte header,
 * 8-byte upl_page_info_t and 40-byte ioPLBlock (source:136-174,205-207).
 *
 * The output describes the pending initMemoryEntries call. No allocation,
 * mapper result, preparation, copy-map conversion or error branch is modeled.
 * Return 1 means outside this reference's scope, not a kernel error code.
 */
#include <stdint.h>
#include <string.h>
#include <limits.h>

enum { APFS_DESCRIPTOR_BYTES = 176, KERNEL_PAGE_SHIFT = 14 };

struct apfs_map_range_input {
    uint64_t descriptor, map, task, kernel_task;
    uint64_t address, length, mapper, max_mem;
    uint64_t map_page_shift, range_count, range_index;
    uint64_t initial_length, initial_pages, memory_type;
};

struct apfs_map_range_output {
    uint64_t covered_start, covered_end, covered_bytes;
    uint64_t length, pages, metadata_bytes, max_pages;
    uint64_t query_return, pending_pc;
    uint64_t call_descriptor, call_size, call_mapper;
};

static uint64_t get_le(const uint8_t *p, unsigned n)
{
    uint64_t value = 0;
    for (unsigned j = 0; j < n; ++j) value |= (uint64_t)p[j] << (j * 8);
    return value;
}

static void put_le(uint8_t *p, unsigned n, uint64_t value)
{
    for (unsigned j = 0; j < n; ++j) p[j] = (uint8_t)(value >> (j * 8));
}

int apfs_nx_map_range_reference(const struct apfs_map_range_input *in,
    uint8_t object[APFS_DESCRIPTOR_BYTES], struct apfs_map_range_output *out)
{
    const uint64_t page_size = UINT64_C(1) << KERNEL_PAGE_SHIFT;
    const uint64_t mask = page_size - 1;
    uint64_t end, rounded_end, covered_start, covered_bytes, pages, total, metadata;

    if (!in || !object || !out) return 1;
    memset(out, 0, sizeof(*out));
    /* This checkpoint is inside the only range, before its first query. */
    if (!in->descriptor || !in->map || !in->task || in->task != in->kernel_task ||
        in->map_page_shift != KERNEL_PAGE_SHIFT || in->range_count != 1 ||
        in->range_index != 0 || in->initial_length || in->initial_pages ||
        in->memory_type != 0x10 || !in->length || in->mapper) return 1;
    if ((get_le(object + 0x20, 4) & 0xf0) != in->memory_type ||
        get_le(object + 0x60, 8) != in->descriptor + 0x78 ||
        get_le(object + 0x68, 4) != in->range_count ||
        get_le(object + 0x70, 8) != in->task ||
        get_le(object + 0x78, 8) != in->address ||
        get_le(object + 0x80, 8) != in->length ||
        get_le(object + 0x90, 8)) return 1;

    /* Overflow guards delimit the normal branch; unsupported inputs do not
     * produce modeled kernel errors or writes to the descriptor. */
    if (in->length > UINT64_MAX - in->address) return 1;
    end = in->address + in->length;
    if (end > UINT64_MAX - mask) return 1;
    covered_start = in->address & ~mask;
    rounded_end = (end + mask) & ~mask;
    if (rounded_end <= covered_start) return 1;
    covered_bytes = rounded_end - covered_start;
    pages = in->initial_pages + (covered_bytes >> KERNEL_PAGE_SHIFT);
    if (pages > UINT32_MAX || pages > (in->max_mem >> KERNEL_PAGE_SHIFT)) return 1;
    total = in->initial_length + in->length;
    metadata = 48 + pages * 8 + (in->range_count * 2) * 40;
    if (metadata > UINT32_MAX) return 1;

    put_le(object + 0x50, 8, total);  /* _length */
    put_le(object + 0x98, 4, pages);  /* _pages */
    out->covered_start = covered_start;
    out->covered_end = rounded_end;
    out->covered_bytes = covered_bytes;
    out->length = total;
    out->pages = pages;
    out->metadata_bytes = metadata;
    out->max_pages = in->max_mem >> KERNEL_PAGE_SHIFT;
    out->query_return = 0; /* KERN_SUCCESS on the modeled arithmetic branch. */
    out->pending_pc = UINT64_C(0xfffffe000866399c);
    out->call_descriptor = in->descriptor;
    out->call_size = metadata;
    out->call_mapper = in->mapper;
    return 0;
}
