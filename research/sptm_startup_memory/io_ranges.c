/* 21G101 89ed8 DT range validation/copy data semantics, before registration. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct sptm_io_range {
    uint64_t physical;
    uint64_t size;
    unsigned char attributes[4];
    unsigned char tag[4];
};
_Static_assert(sizeof(struct sptm_io_range) == 24, "DT/internal row stride");
_Static_assert(offsetof(struct sptm_io_range, size) == 8, "row extent");
_Static_assert(offsetof(struct sptm_io_range, attributes) == 16, "row policy bytes");
_Static_assert(offsetof(struct sptm_io_range, tag) == 20, "row tag");

int sptm_prepare_io_ranges(const struct sptm_io_range *source, uint32_t bytes,
                         uint64_t ram_begin, uint64_t ram_end,
                         struct sptm_io_range *destination, uint32_t *count) {
    *count = 0;
    if (bytes < 24) return 0;
    uint32_t n = bytes/24;
    for (uint32_t i=0; i<n; ++i) {
        uint64_t start = source[i].physical, size = source[i].size;
        if (start & 0x3fff) return 0x8ac68;
        if (size & 0x3fff) return 0x8ac84;
        if (size > UINT64_MAX-start) return 0x8aca0;
        /* The target rejects end==ram_begin as well. */
        if (start < ram_end && start+size >= ram_begin) return 0x8acbc;
        *count = i+1;
    }
    memcpy(destination, source, (size_t)n*24);
    return 0;
}
