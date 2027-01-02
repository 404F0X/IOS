#ifndef TXM_CONTEXT_RECONSTRUCTION_H
#define TXM_CONTEXT_RECONSTRUCTION_H
#include <stdint.h>

typedef struct {
    uint64_t kind, begin, end;
} txm_der_context;

/* Guest addresses are integers. Services operate on the caller's memory.
 * A zero callback result stops the model and retains all preceding effects.
 * parse/materialize are the actual local callees' protocol, not status stubs.
 */
typedef struct {
    void *opaque;
    int (*zero16)(void *, uint64_t pc, uint64_t address);
    int (*read64)(void *, uint64_t pc, uint64_t address, uint64_t *value);
    int (*parse)(void *, uint64_t owner, uint64_t begin, uint64_t end,
                 txm_der_context *context, uint64_t *result);
    int (*materialize)(void *, uint64_t owner, const txm_der_context *context,
                       uint64_t output, uint64_t *result);
} txm_context_services;

typedef struct {
    uint32_t completed, status;
    /* Modeled transfer/call site; a stopped service owns its deeper CPU PC. */
    uint64_t boundary_pc;
} txm_context_result;

/* Readable semantic projection of target 260ac. It models the output bytes,
 * service calls and status. CPU registers/stack/PAC use the instruction adapter.
 */
txm_context_result txm_context_initialize(const txm_context_services *,
    uint64_t owner, uint64_t output, uint64_t der, uint64_t length);
#endif
