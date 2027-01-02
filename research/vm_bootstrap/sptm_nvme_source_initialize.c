/* Compose the existing typed NVMe bodies without changing their boundaries. */
#include "sptm_nvme_source_initialize.h"
#include "sptm_nvme_initialize.h"
#include "sptm_nvme_resume.h"
#include <string.h>

int vm_sptm_nvme_source_initialize_reference(const mapper_bus *bus,
    mapper_word base, mapper_word entry, const sptm_boot_allocate_state *input,
    sptm_io_ranges_result *result, sptm_boot_allocate_state *out) {
    if (entry == base + UINT64_C(0x8e56c))
        return vm_sptm_nvme_initialize_reference(bus, base, input, result, out);
    if (entry == base + UINT64_C(0x785d0))
        return vm_sptm_nvme_queue_request_reference(bus, base, input, result, out);
    if (!result || !out) return 4;
    memset(result, 0, sizeof(*result));
    if (input) *out = *input;
    else memset(out, 0, sizeof(*out));
    result->status = 4;
    result->stop = result->missing = entry;
    return 4;
}
