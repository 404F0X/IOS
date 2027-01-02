/* Inspection of the preallocated SPTM records held in a saved boot image.
 * This joins the actual publication to its backing. It does not assign
 * processors or stand in for a TXM slot consumer. */
#include "monitor_slots.h"
#include <string.h>

int vm_monitor_slots(const unsigned char publication[12],vm_monitor_slot_read read,
                     void *ctx,struct vm_monitor_slot *out,size_t capacity,
                     size_t *completed) {
    if (!publication || !read || !out || !completed) return -1;
    *completed=0;
    uint64_t table;
    uint32_t count;
    memcpy(&table,publication,8);
    memcpy(&count,publication+8,4);
    if (count>capacity || count>(UINT64_MAX-table)/8) return -1;
    for (uint32_t i=0;i<count;i++) {
        uint64_t entry;
        struct vm_monitor_slot slot;
        if (!read(ctx,table+8ull*i,&entry) || entry<0x438) return -2;
        /* 896f4 publishes the address immediately after the three words
         * stored at 89784, 8985c and 896ec in the allocation loop. */
        slot.record=entry-0x438;
        if (!read(ctx,entry-24,&slot.stack) || !read(ctx,entry-16,&slot.monitor_sp) ||
            !read(ctx,entry-8,&slot.context)) return -2;
        out[i]=slot;
        ++*completed;
    }
    return 0;
}
