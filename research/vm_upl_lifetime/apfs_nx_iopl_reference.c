/* Hand-written one-page external-list UPL completion and descriptor prepare.
 * Public vm_page.h:426-432; vm_pageout.c:9315,9645-9650,9780-9796;
 * IOMemoryDescriptor.cpp:4330-4420,4694-4696. All layouts are 21G93 ARM64.
 *
 * The software fixture's page is on queue 2 (USED_BY_COMPRESSOR), as in the
 * existing resident-page example: that branch marks it busy and records its
 * PPN. This is not a general page-fault, page-wire or physical-map model.
 */
#include <stdint.h>
#include <limits.h>
#include <string.h>

struct apfs_iopl_input {
    uint64_t upl, page, vm_object, array_begin, array_end, first_ppn;
    uint64_t descriptor, mixed, data, disk_block, sector_bytes, request_flags;
};

struct apfs_iopl_output {
    uint64_t ppn, upl_flags, bitmap, object_refs_filled, object_refs_released;
    uint64_t object_activity, wire_count, descriptor_flags, highest_page;
    uint64_t mixed_length, transfer_offset, transfer_bytes;
    uint64_t media_descriptor, buffer_descriptor;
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

/* Fill the already allocated UPL, bitmap and external page_info slot. */
int apfs_nx_iopl_fill_reference(const struct apfs_iopl_input *in,
    uint8_t upl[144], uint8_t bitmap[16], uint8_t info[8],
    uint8_t page[48], uint8_t object[256], struct apfs_iopl_output *out)
{
    uint64_t index, ppn, highest, activity, flags;
    if (!in || !upl || !bitmap || !info || !page || !object || !out) return 1;
    memset(out,0,sizeof(*out));
    if (in->request_flags!=0x1401 || in->page<in->array_begin ||
        in->page>=in->array_end || (in->page-in->array_begin)%48 ||
        get_le(upl+0x38,8)!=in->vm_object || get_le(upl+0x20,8) ||
        get_le(upl+0x28,4)!=4096 || get_le(upl+0x18,4)!=0x300 ||
        ((get_le(page+0x24,4)>>16)&15)!=2 || get_le(page+0x2c,4) ||
        get_le(info,8) || get_le(bitmap,8)) return 1;
    index=(in->page-in->array_begin)/48;
    if (in->first_ppn>UINT32_MAX-index) return 1;
    ppn=in->first_ppn+index;
    activity=get_le(object+0x78,4);
    if (activity==UINT32_MAX || get_le(object+0x28,4)<=1) return 1;
    /* vm_object_activity_begin keeps backing alive while UPL owns the page. */
    put_le(object+0x78,4,activity+1);
    put_le(page+0x2c,4,get_le(page+0x2c,4)|1); /* vmp_busy */
    flags=get_le(upl+0x18,4)|0x10000;          /* UPL_HAS_BUSY */
    put_le(upl+0x18,4,flags);
    put_le(bitmap,4,get_le(bitmap,4)|1);       /* entry zero */
    highest=get_le(upl+0x58,4);
    if (ppn>highest) highest=ppn;
    put_le(upl+0x58,4,highest);
    put_le(info,4,ppn); /* ordinary non-device flags remain zero */
    out->ppn=ppn;out->upl_flags=flags;out->bitmap=get_le(bitmap,8);
    out->object_refs_filled=get_le(object+0x28,4);
    out->object_activity=activity+1;
    return 0;
}

int apfs_nx_iopl_release_reference(uint8_t object[256], struct apfs_iopl_output *out)
{
    uint64_t refs=get_le(object+0x28,4);
    if (refs<=1) return 1;
    put_le(object+0x28,4,refs-1); /* vm_map_create_upl's temporary object reference */
    out->object_refs_released=refs-1;
    return 0;
}

/* ioPLBlock's four padding bytes come from the retained caller stack input;
 * each of its semantic fields is computed below. No UPL return is supplied. */
int apfs_nx_iopl_finish_reference(const struct apfs_iopl_input *in,
    const uint8_t upl[144], uint8_t descriptor[176], uint8_t mixed[40],
    uint8_t data[136], const uint8_t caller_iopl[40], struct apfs_iopl_output *out)
{
    uint8_t iopl[40];
    uint64_t old_length, highest, offset, length, flags;
    if (!in || !upl || !descriptor || !mixed || !data || !caller_iopl || !out) return 1;
    old_length=get_le(mixed+0x18,8);
    flags=get_le(descriptor+0x20,4);
    length=get_le(descriptor+0x50,8);
    if (old_length!=56 || get_le(mixed+0x20,8)!=136 ||
        get_le(mixed+0x10,8)!=in->data || get_le(descriptor+0x90,8)!=in->mixed ||
        get_le(descriptor+0x88,4) || get_le(descriptor+0x68,4)!=1 ||
        (flags&0xf3)!=0x12 || get_le(descriptor+0x28,8) ||
        get_le(data,8) || get_le(data+0x28,4)!=1 || length!=4096 ||
        !in->sector_bytes || in->disk_block>UINT64_MAX/in->sector_bytes) return 1;
    offset=get_le(upl+0x20,8)&0x3fff;
    memcpy(iopl,caller_iopl,sizeof(iopl));
    put_le(iopl,8,in->upl);    /* fIOPL */
    put_le(iopl+8,8,0);       /* fPageInfo: first page-info index */
    put_le(iopl+16,8,0);      /* fIOMDOffset: first descriptor range */
    put_le(iopl+24,4,0);      /* fMappedPage: no mapper */
    put_le(iopl+28,4,offset); /* fPageOffset */
    put_le(iopl+32,4,0);      /* fFlags: ordinary non-device page */
    memcpy(data+old_length,iopl,sizeof(iopl));
    put_le(mixed+0x18,8,old_length+sizeof(iopl));
    highest=get_le(upl+0x58,4);
    put_le(descriptor+0x9c,4,highest);
    put_le(descriptor+0x20,4,flags|0x8000); /* PreparedReadOnly from COPYOUT_FROM */
    put_le(descriptor+0x88,4,1);           /* first successful prepare */
    out->wire_count=1;out->descriptor_flags=flags|0x8000;out->highest_page=highest;
    out->mixed_length=old_length+sizeof(iopl);
    out->transfer_offset=in->disk_block*in->sector_bytes;
    out->transfer_bytes=length;
    out->media_descriptor=in->descriptor;out->buffer_descriptor=in->descriptor;
    return 0;
}
