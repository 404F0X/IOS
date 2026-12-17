#include "monitor_range.h"
#include <string.h>

static uint64_t little(const unsigned char *p,unsigned n) {
    uint64_t value=0;
    for(unsigned i=0;i<n;i++) value|=(uint64_t)p[i]<<(8*i);
    return value;
}
static int covers(uint64_t base,uint64_t size,uint64_t at,uint64_t n) {
    return at>=base && n<=size && at-base<=size-n;
}

int txm_monitor_range(const txm_boot_range *range,vm_monitor_read physical,void *context,
                     const txm_monitor_range_options *options,txm_monitor_range_result *out) {
    if(!out) return TXM_RANGE_LAYOUT;
    *out=(txm_monitor_range_result){.image_index=UINT64_MAX,.region_index=UINT64_MAX};
    if(!range || !physical || !options) return out->status=TXM_RANGE_LAYOUT;
    out->stage=1;
    out->physical=range->physical;out->bytes=range->bytes;out->rounded=range->rounded;
    if(!range->physical || (range->physical&0x3fff) || !range->bytes ||
       range->bytes>UINT64_MAX-0x3fff ||
       range->rounded!=((range->bytes+0x3fff)&~UINT64_C(0x3fff)) ||
       range->rounded>UINT64_MAX-range->physical ||
       options->monitor>UINT64_MAX-UINT64_C(0xa5418)-40*40) return out->status=TXM_RANGE_LAYOUT;
    out->pages=range->rounded>>14;
    out->end=range->physical+range->bytes;out->rounded_end=range->physical+range->rounded;
    vm_monitor_regions memory={0};
    int code=vm_monitor_regions_open(&memory,physical,context,options->count_pa,options->rows_pa);
    if(code) {out->status=code==VM_REGION_PHYSICAL?TXM_RANGE_UNREADABLE:TXM_RANGE_LAYOUT;goto done;}
    out->region_count=memory.count;
    out->stage=2;
    unsigned char raw[40];
    char names[40][40];
    if(!vm_monitor_region_read(&memory,options->monitor+0xa5410,raw,4)) goto unreadable;
    out->catalog_count=little(raw,4);
    if(!out->catalog_count || out->catalog_count>40) {out->status=TXM_RANGE_LAYOUT;goto done;}
    for(uint64_t i=0;i<out->catalog_count;i++) {
        if(!vm_monitor_region_read(&memory,options->monitor+0xa5418+i*40,raw,40) ||
           !vm_monitor_region_read(&memory,little(raw,8),names[i],40)) goto unreadable;
        if(!memchr(names[i],0,40)) {out->status=TXM_RANGE_LAYOUT;goto done;}
        uint64_t pa=little(raw+16,8),va=little(raw+24,8),pages=little(raw+32,4),size=pages<<14;
        if(size>UINT64_MAX-pa || size>UINT64_MAX-va) {out->status=TXM_RANGE_LAYOUT;goto done;}
        out->examined++;
        if(pa==range->physical) out->start_matches++;
        if(pa==range->physical && size==range->rounded) out->exact_matches++;
        if(pa<out->rounded_end && range->physical<pa+size) out->overlap_matches++;
        if(!covers(pa,size,range->physical,range->rounded)) continue;
        out->covering_matches++;
        if(out->covering_matches!=1) continue;
        out->image_index=i;out->image_pa=pa;out->image_va=va;out->image_pages=pages;
        out->image_bytes=size;out->image_end=pa+size;out->image_va_end=va+size;
        out->offset_in_image=range->physical-pa;
        out->bytes_remaining=pa+size-out->end;out->rounded_remaining=pa+size-out->rounded_end;
        memcpy(out->name,names[i],40);
    }
    out->stage=3;
    if(!out->covering_matches) {out->status=TXM_RANGE_NOT_FOUND;goto done;}
    for(uint64_t i=0;i<out->catalog_count;i++) if(!strcmp(names[i],out->name)) out->name_matches++;
    if(out->covering_matches!=1 || out->name_matches!=1) {out->status=TXM_RANGE_AMBIGUOUS;goto done;}
    out->stage=4;
    for(uint64_t i=0;i<memory.count;i++) {
        const vm_monitor_region *row=&memory.rows[i];
        if(!covers(row->physical,row->size,range->physical,range->rounded)) continue;
        out->region_matches++;
        if(out->region_matches!=1) continue;
        out->region_index=i;out->region_pa=row->physical;out->region_va=row->virtual_base;
        out->region_bytes=row->size;out->region_end=row->physical+row->size;
    }
    if(!out->region_matches) {out->status=TXM_RANGE_REGION_ABSENT;goto done;}
    if(out->region_matches!=1) {out->status=TXM_RANGE_REGION_AMBIGUOUS;goto done;}
    out->range_va=out->image_va+out->offset_in_image;
    out->range_va_end=out->range_va+range->rounded;
    if(!out->image_va || !out->region_va ||
       out->range_va!=out->region_va+(range->physical-out->region_pa)) {
        out->status=TXM_RANGE_ADDRESS_MISMATCH;goto done;
    }
    if(range->rounded>SIZE_MAX ||
       !vm_monitor_region_location(&memory,out->range_va,(size_t)range->rounded,&out->translated_pa)) {
        out->status=TXM_RANGE_ADDRESS_MISMATCH;goto done;
    }
    if(out->translated_pa!=range->physical) {out->status=TXM_RANGE_ADDRESS_MISMATCH;goto done;}
    out->stage=5;
    goto done;
unreadable:
    out->status=TXM_RANGE_UNREADABLE;
done:
    out->reads=memory.reads;out->read_bytes=memory.bytes;
    out->memory_status=memory.status;out->missing=memory.missing;out->width=memory.width;
    out->missing_is_physical=memory.status==VM_REGION_PHYSICAL;
    vm_monitor_regions_close(&memory);
    return (int)out->status;
}
