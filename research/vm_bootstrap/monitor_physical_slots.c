#include "monitor_physical_slots.h"

typedef struct {
    vm_monitor_regions *memory;
    vm_monitor_physical_slots_result *result;
} slot_reader;

static uint64_t little(const unsigned char *p, unsigned width) {
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static int word(void *opaque, uint64_t address, uint64_t *out) {
    slot_reader *reader = opaque;
    unsigned char raw[8];
    reader->result->last_address = address;
    reader->result->last_value = 0;
    if (!vm_monitor_region_read(reader->memory, address, raw, sizeof raw)) return 0;
    *out = little(raw, sizeof raw);
    reader->result->last_value = *out;
    return 1;
}

int vm_monitor_physical_slots(vm_monitor_read physical, void *context,
    uint64_t count_pa, uint64_t rows_pa, uint64_t args,
    struct vm_monitor_slot *out, size_t capacity,
    vm_monitor_physical_slots_result *result) {
    if (!physical || !out || !result) return -1;
    *result = (vm_monitor_physical_slots_result){.stage = VM_PHYSICAL_SLOTS_REGIONS};
    vm_monitor_regions memory;
    int status = vm_monitor_regions_open(&memory, physical, context, count_pa, rows_pa);
    if (status) goto done;
    result->stage = VM_PHYSICAL_SLOTS_PUBLICATION;
    if (args > UINT64_MAX - 0x15c) {
        status = -1;
        goto done;
    }
    unsigned char publication[12];
    if (!vm_monitor_region_read(&memory, args + 0x150, publication, sizeof publication)) {
        status = -2;
        goto done;
    }
    result->table = little(publication, 8);
    result->count = little(publication + 8, 4);
    result->stage = VM_PHYSICAL_SLOTS_RECORDS;
    slot_reader reader = {&memory, result};
    size_t completed = 0;
    status = vm_monitor_slots(publication, word, &reader, out, capacity, &completed);
    result->completed = completed;
    if (!status) result->stage = VM_PHYSICAL_SLOTS_DONE;
done:
    result->regions = memory.count;
    result->reads = memory.reads;
    result->bytes = memory.bytes;
    result->missing = memory.missing;
    result->width = memory.width;
    result->memory_status = memory.status;
    result->component_status = status;
    vm_monitor_regions_close(&memory);
    return status;
}
