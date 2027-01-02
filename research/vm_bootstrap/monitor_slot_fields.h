#ifndef VM_MONITOR_SLOT_FIELDS_H
#define VM_MONITOR_SLOT_FIELDS_H
#include "monitor_regions.h"
#include "monitor_slots.h"

enum vm_monitor_slot_field_id {
    VM_SLOT_BYTE410, VM_SLOT_BYTE438, VM_SLOT_WORD440,
    VM_SLOT_AFFINITY, VM_SLOT_ORDINAL, VM_SLOT_FIELD_COUNT
};
enum vm_monitor_slot_field_source {
    VM_SLOT_SNAPSHOT = 1, VM_SLOT_INITIALIZER = 2,
    VM_SLOT_REGISTRATION = 4, VM_SLOT_CURRENT_STORE = 8
};
enum vm_monitor_slot_field_meaning {
    VM_SLOT_MEANING_UNKNOWN, VM_SLOT_REGISTERED_AFFINITY, VM_SLOT_REGISTRATION_ORDINAL
};
enum vm_monitor_slot_fields_status {
    VM_SLOT_FIELDS_OK, VM_SLOT_FIELDS_ARGUMENT, VM_SLOT_FIELDS_REGIONS,
    VM_SLOT_FIELDS_READ, VM_SLOT_FIELDS_EVIDENCE
};

typedef struct {
    uint64_t value, physical, evidence_pc;
    unsigned source, evidence, meaning, readable;
} vm_monitor_slot_field;
typedef struct {
    uint64_t record;
    vm_monitor_slot_field fields[VM_SLOT_FIELD_COUNT];
} vm_monitor_slot_fields_row;
/* Retired ordinary writes only, in chronological order per field. The caller
 * owns their provenance and must keep them in the same snapshot lineage.
 * pc is the saved instruction address, physical its translated store address.
 * source is exactly INITIALIZER, REGISTRATION or CURRENT_STORE, never SNAPSHOT.
 */
typedef struct {
    uint64_t slot, field, pc, physical, value;
    unsigned source;
} vm_monitor_slot_field_evidence;
typedef struct {
    uint64_t completed, fields_read, reads, bytes, missing, width;
    uint64_t failed_slot, failed_field, evidence_used;
    unsigned status, memory_status;
} vm_monitor_slot_fields_result;

/* Read exactly ten existing vm_monitor_slot records through the ordinary
 * region reader. physical may be vm_monitor_published_read with its view ctx.
 * base is the image base used to validate the supported retired store PCs.
 * No writes, register actions, CPU activation or online-state inference.
 * A complete-width reader must return 0 if ANY requested byte is absent;
 * neither this ABI nor vm_monitor_read can detect a callback that invents bytes.
 * On failure readable marks the actual bytes already obtained; completed only
 * counts full rows and is not a CPU-online count. source is the latest explicit
 * evidence, evidence is its accumulated bitmask (including older initialization).
 * Snapshot bytes without evidence keep UNKNOWN meaning, including numeric zero.
 * Historical evidence may be superseded; the final evidence for each field must
 * match its current physical bytes. Meanings of 410/438/440 always stay UNKNOWN.
 * Inputs/outputs must be distinct, capacity >= 10; output is cleared on entry.
 */
int vm_monitor_slot_fields(vm_monitor_read physical, void *ctx,
    uint64_t count_pa, uint64_t rows_pa, uint64_t base,
    const struct vm_monitor_slot *slots, size_t count,
    const vm_monitor_slot_field_evidence *evidence, size_t evidence_count,
    vm_monitor_slot_fields_row *out, size_t capacity,
    vm_monitor_slot_fields_result *result);
#endif
