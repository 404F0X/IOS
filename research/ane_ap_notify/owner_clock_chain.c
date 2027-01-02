/* Read-only independent checks of this continuation's newly produced fields. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

uint64_t owner_clock_convert(uint64_t sample,uint64_t offset,unsigned negative,
                             uint32_t divisor_override,uint32_t frequency) {
    uint64_t ticks=sample+(negative ? (uint64_t)(0-offset) : offset);
    if (divisor_override) return ticks/divisor_override;
    return frequency ? (ticks*UINT64_C(1000000))/frequency : 0;
}

int owner_clock_free_queue(const unsigned char *cells,uint32_t capacity,
                           uint32_t read_index,uint32_t write_index,uint32_t count) {
    if (capacity!=count+1 || read_index!=0 || write_index!=count-1) return 0;
    for (uint32_t i=0;i<capacity;i++) {
        uint64_t value=0;
        if (cells[i*9]!=(i<count-1)) return 0;
        if (i<count-1) {
            memcpy(&value,cells+i*9+1,8);
            if (value!=i+1) return 0;
        }
    }
    return 1;
}

int owner_clock_ready_heads(const uint64_t *heads,uint64_t base,unsigned priority,
                            uint64_t thread) {
    for (unsigned i=0;i<64;i++) {
        uint64_t expected=i==priority ? thread : base+16*i;
        if (heads[2*i+1]!=expected) return 0;
        if (heads[2*i]!=(i==priority ? thread : 0)) return 0;
    }
    return 1;
}

void owner_clock_registry_grow(const uint64_t *old,uint32_t old_count,
                               uint64_t *result,uint32_t new_count) {
    memcpy(result,old,(size_t)old_count*8);
    memset(result+old_count,0,(size_t)(new_count-old_count)*8);
}
