#include "sptm_debug_publication.h"
#include <string.h>

int vm_sptm_debug_publication(const mapper_bus *bus, mapper_word base,
    mapper_word entry, const sptm_boot_allocate_state *input,
    sptm_boot_allocate_result *r, sptm_boot_allocate_state *out) {
    if (!input || !r || !out)
        return 4;
    memset(r, 0, sizeof(*r));
    *out = *input;
    if (entry != base + 0x75e6c) {
        r->status = 4;
        r->stop = r->missing = entry;
        return 4;
    }
    /* ADR X8,debug_header; NOP; STR X8,[X9,#0x60]. */
    out->x[8] = base + 0x65000;
    out->known_mask |= UINT64_C(1) << 8;
    r->stop = base + 0x75e74;
    if (!(out->known_mask & (UINT64_C(1) << 9))) {
        r->status = 3;
        r->missing = 9;
        return 3;
    }
    mapper_word address = out->x[9] + 0x60;
    if (!bus || !bus->write ||
        !bus->write(bus->opaque, r->stop, address, 8, out->x[8])) {
        r->status = 2;
        r->missing = address;
        r->width = 8;
        return 2;
    }
    r->writes = 1;
    r->stop = base + 0x75e78;
    return 0;
}
