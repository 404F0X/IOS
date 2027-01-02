#ifndef VM_MONITOR_SLOTS_H
#define VM_MONITOR_SLOTS_H
#include <stdint.h>
#include <stddef.h>

struct vm_monitor_slot {
    uint64_t record, stack, monitor_sp, context;
};
typedef int (*vm_monitor_slot_read)(void *,uint64_t,uint64_t *);

/* Decode the saved 12-byte publication (pointer followed by count).
 * Each successful call to read supplies one guest word from the same image. */
int vm_monitor_slots(const unsigned char publication[12],vm_monitor_slot_read read,
                     void *ctx,struct vm_monitor_slot *out,size_t capacity,
                     size_t *completed);
#endif
