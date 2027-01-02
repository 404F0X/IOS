/* Run the startup dispatcher and its two SecureDT services on the same
 * register bank and memory bus. Each call supplies the next PC, including
 * the authenticated callback destination and the actual return address. */
#include "pmap_bootstrap_phystokv.h"
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))

static void dt_call(const pmap_bootstrap_dt_bus *bus, U pc,
                    pmap_bootstrap_dt_state *state, pmap_bootstrap_phystokv_result *step) {
    pmap_bootstrap_dt_result dt;
    vm_pmap_bootstrap_dt_service(bus, pc, state, &dt, state);
    step->status = dt.status;
    step->stop = dt.stop;
    step->missing = dt.missing;
    step->width = dt.width;
    step->reads = dt.reads;
    step->writes = dt.writes;
    step->actions = dt.actions;
    step->value = dt.value;
    step->returned = dt.returned;
}

int vm_pmap_bootstrap_startup_sequence(
    const pmap_bootstrap_dt_bus *bus, U entry, const pmap_bootstrap_dt_state *input,
    pmap_bootstrap_phystokv_result *result, pmap_bootstrap_dt_state *out, U boundary) {
    if (!result || !out || !input)
        return 4;
    *out = *input;
    memset(result, 0, sizeof(*result));
    result->stop = entry;
    while (result->stop != boundary) {
        U pc = result->stop;
        pmap_bootstrap_phystokv_result step = {0};
        if (pc == K(8700a50) || pc == K(8700d6c))
            dt_call(bus, pc, out, &step);
        else
            vm_pmap_bootstrap_phystokv_reference(bus, pc, out, &step, out);
        step.reads += result->reads;
        step.writes += result->writes;
        step.actions += result->actions;
        *result = step;
        if (step.status)
            return (int)step.status;
    }
    return 0;
}
