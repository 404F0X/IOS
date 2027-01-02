#include "monitor_slot_fields.h"
#include <string.h>

static const unsigned offsets[VM_SLOT_FIELD_COUNT] = {0x410,0x438,0x440,0xdc0,0xdc8};
static const unsigned widths[VM_SLOT_FIELD_COUNT] = {1,1,8,8,2};

static int supported(const vm_monitor_slot_field_evidence *e, uint64_t base) {
    if (e->pc < base) return 0;
    uint64_t pc=e->pc-base;
    switch (e->source) {
    case VM_SLOT_INITIALIZER:
        return !e->value && ((e->field==VM_SLOT_BYTE410 && pc==0x89d9c) ||
                            (e->field==VM_SLOT_BYTE438 && pc==0x89da0));
    case VM_SLOT_REGISTRATION:
        return (e->field==VM_SLOT_AFFINITY && pc==0x72fa4) ||
               (e->field==VM_SLOT_ORDINAL && pc==0x72fa0 && e->value<=UINT16_MAX);
    case VM_SLOT_CURRENT_STORE:
        return (e->field==VM_SLOT_BYTE410 && pc==0x75db0 && e->value==4) ||
               (e->field==VM_SLOT_BYTE438 && pc==0x75de4 && e->value==5) ||
               (e->field==VM_SLOT_WORD440 && pc==0x75dc8 && !e->value);
    default: return 0;
    }
}

int vm_monitor_slot_fields(vm_monitor_read physical,void *ctx,
    uint64_t count_pa,uint64_t rows_pa,uint64_t base,
    const struct vm_monitor_slot *slots,size_t count,
    const vm_monitor_slot_field_evidence *evidence,size_t evidence_count,
    vm_monitor_slot_fields_row *out,size_t capacity,vm_monitor_slot_fields_result *r) {
    if (!r) return VM_SLOT_FIELDS_ARGUMENT;
    *r=(vm_monitor_slot_fields_result){.failed_slot=UINT64_MAX,.failed_field=UINT64_MAX};
    if (!physical || !slots || !out || count!=10 || capacity<count ||
        (evidence_count && !evidence)) return r->status=VM_SLOT_FIELDS_ARGUMENT;
    memset(out,0,count*sizeof(*out));
    for (size_t i=0;i<count;++i) {
        if (!slots[i].record || slots[i].record>UINT64_MAX-0xdca)
            return r->status=VM_SLOT_FIELDS_ARGUMENT;
        for (size_t j=0;j<i;++j) if (slots[i].record==slots[j].record)
            return r->status=VM_SLOT_FIELDS_ARGUMENT;
        out[i].record=slots[i].record;
    }
    vm_monitor_regions memory={0};
    if (vm_monitor_regions_open(&memory,physical,ctx,count_pa,rows_pa)) {
        r->status=VM_SLOT_FIELDS_REGIONS;
        goto done;
    }
    for (size_t i=0;i<count;++i) {
        for (unsigned f=0;f<VM_SLOT_FIELD_COUNT;++f) {
            vm_monitor_slot_field *v=&out[i].fields[f];
            uint64_t a=slots[i].record+offsets[f];
            unsigned char raw[8];
            if (!vm_monitor_region_location(&memory,a,widths[f],&v->physical) ||
                !vm_monitor_region_read(&memory,a,raw,widths[f])) {
                r->failed_slot=i; r->failed_field=f;
                r->status=VM_SLOT_FIELDS_READ;
                goto done;
            }
            for (unsigned b=0;b<widths[f];++b) v->value|=(uint64_t)raw[b]<<(8*b);
            v->readable=1; v->source=VM_SLOT_SNAPSHOT; ++r->fields_read;
        }
        ++r->completed;
    }
    /* Store last evidence values separately: historical initializer values
     * need not equal bytes subsequently replaced by the current CPU stores. */
    uint64_t last[10][VM_SLOT_FIELD_COUNT]={{0}};
    for (size_t i=0;i<evidence_count;++i) {
        const vm_monitor_slot_field_evidence *e=&evidence[i];
        r->failed_slot=e->slot; r->failed_field=e->field;
        if (e->slot>=count || e->field>=VM_SLOT_FIELD_COUNT || !supported(e,base)) {
            r->status=VM_SLOT_FIELDS_EVIDENCE; goto done;
        }
        vm_monitor_slot_field *v=&out[e->slot].fields[e->field];
        if (e->physical!=v->physical) {r->status=VM_SLOT_FIELDS_EVIDENCE;goto done;}
        v->source=e->source; v->evidence|=e->source; v->evidence_pc=e->pc;
        last[e->slot][e->field]=e->value; ++r->evidence_used;
    }
    for (size_t i=0;i<count;++i) for (unsigned f=0;f<VM_SLOT_FIELD_COUNT;++f) {
        vm_monitor_slot_field *v=&out[i].fields[f];
        if (v->evidence && last[i][f]!=v->value) {
            r->failed_slot=i; r->failed_field=f;
            r->status=VM_SLOT_FIELDS_EVIDENCE; goto done;
        }
        if (v->source==VM_SLOT_REGISTRATION)
            v->meaning=f==VM_SLOT_AFFINITY ? VM_SLOT_REGISTERED_AFFINITY : VM_SLOT_REGISTRATION_ORDINAL;
    }
    r->failed_slot=r->failed_field=UINT64_MAX;
done:
    r->reads=memory.reads; r->bytes=memory.bytes;
    r->memory_status=memory.status; r->missing=memory.missing; r->width=memory.width;
    vm_monitor_regions_close(&memory);
    return r->status;
}
