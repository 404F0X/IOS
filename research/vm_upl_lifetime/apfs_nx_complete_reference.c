/* Hand-written 21G93 normal complete(0), for the retained one-page fixture.
 *
 * The callback carries NotOpen and zero transferred bytes, while complete's
 * direction argument is zero. Thus fCompletionError stays clear and the
 * descriptor commits its read-only UPL, rather than aborting it.
 * Public IOMemoryDescriptor.cpp:4724-4851; vm_pageout.c:7729-7820,
 * 8170-8270,8750-8768; vm_object.h:1215-1228.
 *
 * Only the fixture's external-list, queue-state-2 page is covered. Allocator
 * stock is read from the input caches. Trace-ID Reserved allocation at the
 * final return is a separate service boundary; no returned pointer is input.
 */
#include <stdint.h>
#include <string.h>
#include <limits.h>

enum { DESC_BYTES=176, MIXED_BYTES=40, DATA_BYTES=136,
       UPL_BYTES=192, BITMAP_BYTES=16, CACHE_BYTES=192 };

struct apfs_complete_input {
    uint64_t descriptor, mixed, data, upl, bitmap, page, object;
    uint64_t header_cache, bitmap_cache, header_bytes, mutex_count;
    uint64_t callback_status, transferred, direction;
};

struct apfs_complete_output {
    uint64_t commit_upl, commit_offset, commit_size, commit_flags;
    uint64_t commit_page_list, commit_page_count;
    uint64_t wire_count, page_busy, object_activity, object_refs, bitmap;
    uint64_t header_free_count, bitmap_free_count, mutex_count, mixed_length;
    uint64_t descriptor_flags, complete_return, callback_status, transferred;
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

int apfs_nx_complete_begin_reference(const struct apfs_complete_input *in,
    uint8_t descriptor[DESC_BYTES], const uint8_t mixed[MIXED_BYTES],
    const uint8_t data[DATA_BYTES], const uint8_t upl[UPL_BYTES],
    struct apfs_complete_output *out)
{
    uint64_t page_bytes, iopl_start, count, length, flags;
    if (!in || !descriptor || !mixed || !data || !upl || !out) return 1;
    memset(out,0,sizeof(*out));
    flags=get_le(descriptor+0x20,4);
    page_bytes=get_le(data+0x28,4)*8;
    iopl_start=48+page_bytes;
    length=get_le(mixed+0x18,8);
    if (length<iopl_start || (length-iopl_start)%40) return 1;
    count=(length-iopl_start)/40;
    if (in->direction || in->callback_status!=UINT64_C(0xe00002cd) || in->transferred ||
        flags!=0x8112 || get_le(descriptor+0x88,4)!=1 ||
        get_le(descriptor+0x90,8)!=in->mixed || get_le(descriptor+0x28,8) ||
        get_le(descriptor+0x34,2) || get_le(mixed+0x10,8)!=in->data ||
        get_le(mixed+0x20,8)!=DATA_BYTES || get_le(data,8) ||
        (data[0x2d]&3) || page_bytes!=8 || count!=1 ||
        get_le(data+iopl_start,8)!=in->upl || get_le(upl+0x88,8)!=in->bitmap ||
        get_le(upl+0x38,8)!=in->object || get_le(upl+0x18,4)!=0x10300 ||
        get_le(upl+0x10,4)!=1 || !get_le(upl+0x28,4)) return 1;
    put_le(descriptor+0x88,4,0);
    out->commit_upl=in->upl;
    out->commit_offset=0;
    out->commit_size=get_le(upl+0x28,4);
    out->commit_flags=0;
    out->commit_page_list=0;
    out->commit_page_count=0;
    out->wire_count=0;
    out->mixed_length=length;
    out->descriptor_flags=flags;
    out->callback_status=in->callback_status;
    out->transferred=in->transferred;
    return 0;
}

int apfs_nx_complete_commit_reference(const struct apfs_complete_input *in,
    const uint8_t upl[UPL_BYTES], uint8_t bitmap[BITMAP_BYTES],
    uint8_t page[48], uint8_t object[256], struct apfs_complete_output *out)
{
    uint64_t activity, busy, bits;
    if (!in || !upl || !bitmap || !page || !object || !out) return 1;
    activity=get_le(object+0x78,4);
    busy=get_le(page+0x2c,4);
    bits=get_le(bitmap,4);
    if (get_le(upl+0x18,4)!=0x10300 || get_le(object+0x20,8)!=in->page ||
        ((get_le(page+0x24,4)>>16)&15)!=2 || !(busy&1) || bits!=1 ||
        activity!=1 || !get_le(object+0x28,4)) return 1;
    /* External-list UPL_LITE: retire entry zero. Queue state 2 takes
     * DW_clear_busy | DW_PAGE_WAKEUP and does not alter its queue/wire bits. */
    put_le(bitmap,4,bits&~UINT64_C(1));
    put_le(page+0x2c,4,busy&~UINT64_C(1));
    put_le(object+0x78,4,activity-1); /* last-page vm_object_activity_end */
    out->bitmap=get_le(bitmap,8);
    out->page_busy=get_le(page+0x2c,4)&1;
    out->object_activity=activity-1;
    out->object_refs=get_le(object+0x28,4);
    return 0;
}

/* A finite per-CPU free magazine, with its slot array inside the cache. */
static int free_slot(uint8_t cache[CACHE_BYTES], uint64_t cache_address,
    uint64_t pointer, uint64_t *new_count)
{
    uint64_t count=get_le(cache+6,2), slots=get_le(cache+16,8), displacement;
    if (count==UINT16_MAX || slots<cache_address || slots-cache_address>CACHE_BYTES) return 1;
    displacement=slots-cache_address+count*8;
    if (displacement>CACHE_BYTES-8) return 1;
    put_le(cache+displacement,8,pointer);
    put_le(cache+6,2,count+1);
    *new_count=count+1;
    return 0;
}

int apfs_nx_complete_dispose_reference(const struct apfs_complete_input *in,
    uint8_t descriptor[DESC_BYTES], uint8_t mixed[MIXED_BYTES], uint8_t data[DATA_BYTES],
    uint8_t upl[UPL_BYTES], uint8_t bitmap[BITMAP_BYTES],
    uint8_t header_cache[CACHE_BYTES], uint8_t bitmap_cache[CACHE_BYTES],
    struct apfs_complete_output *out)
{
    uint64_t flags;
    if (!in || !descriptor || !mixed || !data || !upl || !bitmap ||
        !header_cache || !bitmap_cache || !out) return 1;
    if (in->header_bytes!=UPL_BYTES || !in->mutex_count ||
        get_le(upl+0x10,4)!=1 || get_le(bitmap,8) ||
        get_le(descriptor+0x88,4) || get_le(mixed+0x18,8)!=96) return 1;
    if (free_slot(bitmap_cache,in->bitmap_cache,in->bitmap,&out->bitmap_free_count)) return 1;
    if (free_slot(header_cache,in->header_cache,in->upl,&out->header_free_count)) return 1;
    /* upl_deallocate releases the final ref, destroys its mutex and frees the
     * bitmap/header. The retained allocator profile clears free elements. */
    memset(bitmap,0,BITMAP_BYTES);
    memset(upl,0,UPL_BYTES);
    out->mutex_count=in->mutex_count-1;
    put_le(mixed+0x18,8,48); /* setLength(computeDataSize(0,0)); capacity stays. */
    put_le(data+0x20,8,0);   /* kIOPreparationIDUnprepared */
    flags=get_le(descriptor+0x20,4)&~UINT64_C(0x8000);
    put_le(descriptor+0x20,4,flags);
    out->descriptor_flags=flags;
    out->mixed_length=48;
    out->complete_return=0;
    return 0;
}
