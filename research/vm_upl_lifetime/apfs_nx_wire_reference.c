/* Hand-written normal APFS writeback -> first vm_map_create_upl arguments.
 * Public IOMemoryDescriptor.cpp:4083-4316,4665-4695,6220-6258.
 *
 * Scope: first prepare, direction inherited as Out, one virtual range,
 * 16-KiB kernel map, byteAlignUPL=true, no memRef or mapper, existing metadata
 * capacity sufficient, dynamic backing outside the kernel-static-UPL branch.
 * No UPL return or tag lookup is modeled. Return 1 means outside this scope.
 */
#include <stdint.h>
#include <limits.h>
#include <string.h>

enum { DESCRIPTOR_BYTES=176, MIXED_BYTES=40, DATA_BYTES=136 };

struct apfs_wire_input {
    uint64_t descriptor, mixed, data, task, kernel_task;
    uint64_t map, kernel_map, map_page_shift, for_direction;
};

struct apfs_wire_output {
    uint64_t direction, physical_span, appended_bytes, entries_length;
    uint64_t page_offset, mapped_page, dma_access, wire_count;
    uint64_t call_map, call_start, indirect_size, page_info;
    uint64_t indirect_page_count, indirect_flags, pending_pc;
};

static uint64_t get_le(const uint8_t *p, unsigned n)
{
    uint64_t v=0;
    for (unsigned j=0;j<n;++j) v|=(uint64_t)p[j]<<(j*8);
    return v;
}

static void put_le(uint8_t *p, unsigned n, uint64_t v)
{
    for (unsigned j=0;j<n;++j) p[j]=(uint8_t)(v>>(j*8));
}

int apfs_nx_wire_reference(const struct apfs_wire_input *in,
    uint8_t object[DESCRIPTOR_BYTES], uint8_t mixed[MIXED_BYTES],
    uint8_t data[DATA_BYTES], struct apfs_wire_output *out)
{
    uint64_t flags, direction, length, start, end, span, pages, old_length;
    uint64_t append, new_length, num_info, request;
    const uint64_t page_size=UINT64_C(1)<<14;
    const uint64_t page_mask=page_size-1;
    const uint64_t max_upl=UINT64_C(64)*1024*1024;

    if (!in || !object || !mixed || !data || !out) return 1;
    memset(out,0,sizeof(*out));
    flags=get_le(object+0x20,4);
    direction=in->for_direction;
    if (!(direction&3)) direction|=flags&3;
    /* A15CFCC supplies direction zero; the descriptor contributes Out=2. */
    if (in->for_direction || direction!=2 || (flags&0xf0)!=0x10 ||
        !in->descriptor || !in->mixed || !in->data || !in->task ||
        in->task!=in->kernel_task || !in->map || in->map!=in->kernel_map ||
        in->map_page_shift!=14 || get_le(object+0x28,8) || /* _memRef */
        get_le(object+0x88,4) || /* _wireCount: first preparation */
        get_le(object+0x90,8)!=in->mixed ||
        get_le(object+0x70,8)!=in->task ||
        get_le(object+0x60,8)!=in->descriptor+0x78 ||
        get_le(object+0x68,4)!=1 || get_le(data,8) || /* fMapper */
        get_le(mixed+0x10,8)!=in->data ||
        get_le(mixed+0x20,8)!=DATA_BYTES) return 1;
    old_length=get_le(mixed+0x18,8);
    pages=get_le(data+0x28,4);
    if (old_length!=48 || pages!=1 || pages!=get_le(object+0x98,4)) return 1;
    start=get_le(object+0x78,8);
    length=get_le(object+0x80,8);
    if (!length || length!=get_le(object+0x50,8) || length>UINT64_MAX-start) return 1;
    end=start+length;
    if (end>UINT64_MAX-page_mask) return 1;
    span=((end+page_mask)&~page_mask)-(start&~page_mask);
    if (!span) return 1;
    if (span>max_upl) span=max_upl;
    num_info=span>>14;
    request=length>span?span:length; /* byteAlignUPL preserves byte length. */
    append=pages*8; /* sizeof(upl_page_info_t), target ARM64 layout. */
    new_length=old_length+append;
    if (new_length>DATA_BYTES || append>UINT32_MAX || request>UINT32_MAX) return 1;

    /* fDMAAccess=Read (bits 6..7), fMappedBaseValid=false (bit 1). */
    data[0x2d]=(uint8_t)(((data[0x2d]&0x3f)|0x40)&~2u);
    put_le(data+0x10,8,0); /* fMappedBase */
    /* Existing capacity suffices: MixedData::setLength only changes length.
     * Its unused page-info storage is inherited from the zeroed allocation. */
    put_le(mixed+0x18,8,new_length);

    out->direction=direction;
    out->physical_span=span;
    out->appended_bytes=append;
    out->entries_length=new_length;
    out->page_offset=0;
    out->mapped_page=0;
    out->dma_access=1;
    out->wire_count=get_le(object+0x88,4);
    out->call_map=in->map;
    out->call_start=start;
    out->indirect_size=request;
    out->page_info=in->data+48; /* pageIndex=0 */
    out->indirect_page_count=num_info;
    out->indirect_flags=0x1|0x1000|0x400; /* COPYOUT_FROM | IO_WIRE | LITE */
    out->pending_pc=UINT64_C(0xfffffe00080fb0a4);
    return 0;
}
