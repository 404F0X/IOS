/* Independent byte decoder for the 24-byte little-endian ADT ABI. */
#include <stdint.h>
#include <stddef.h>

static uint64_t le(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) v |= (uint64_t)p[i] << (8*i);
    return v;
}

/* Output is four uint64 lanes per row, never a combined flags/signature Q. */
int loader_io_decode(const uint8_t *input, size_t bytes, uint64_t *output) {
    if (bytes % 24) return -1;
    for (size_t i = 0; i < bytes/24; ++i) {
        const uint8_t *p = input + 24*i;
        output[4*i] = le(p,8);
        output[4*i+1] = le(p+8,8);
        output[4*i+2] = le(p+16,4);
        output[4*i+3] = le(p+20,4);
    }
    return 0;
}
