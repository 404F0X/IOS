/* EXCLUDED_SCHEDULE_DIAGNOSTIC: preserved arithmetic differential evidence.
 * Readable semantics of the executed kalloc_init/first heap-name prefix.
 * Resource allocation remains a request, never an invented zone result. */
#include <stdint.h>
#include <stddef.h>

uint64_t typed_scratch_slots(void) { return (256u << 10) / sizeof(uint64_t); }

void typed_zone_sizes(uint32_t out[22]) {
    uint32_t size=32, step=16;
    out[0]=16; out[1]=32;
    for (unsigned n=0; n<10; ++n) {
        out[2+n*2]=size+step;
        out[3+n*2]=size+step*2;
        step*=2; size+=step;
    }
}

size_t typed_zone_name(unsigned size, char *out, size_t capacity) {
    const char prefix[]="kalloc.";
    char reversed[10]; size_t digits=0, at=0;
    do { reversed[digits++]=(char)('0'+size%10); size/=10; } while(size);
    if (capacity < sizeof(prefix)+digits) return 0;
    for (size_t i=0; i<sizeof(prefix)-1; ++i) out[at++]=prefix[i];
    while (digits) out[at++]=reversed[--digits];
    out[at]=0; return at;
}

/* zalloc_permanent's actual ticket/preemption acquisition before refill. */
void typed_permanent_request(uint64_t length, uint64_t align_mask,
                             uint32_t old_ticket, uint32_t old_preemption,
                             uint64_t out[4]) {
    out[0]=(length+align_mask)&~align_mask;
    out[1]=(uint32_t)(old_ticket+0x01000000u);
    out[2]=(uint32_t)(old_preemption+1);
    out[3]=((old_ticket>>24)&255)==((old_ticket>>16)&255);
}

/* os_hash_kernel_pointer, before turnstile ts_htable_buckets is read. */
uint32_t typed_pointer_hash(uint64_t event) {
    uint32_t h=(uint32_t)(event>>4)*0x5052acdbu;
    uint32_t reversed=((h&255)<<24)|((h&0xff00)<<8)|
                      ((h>>8)&0xff00)|((h>>24)&255);
    return h^reversed;
}
