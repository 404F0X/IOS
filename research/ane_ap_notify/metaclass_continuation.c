/* XNU 10063.141.1 OSMetaClass.cpp:780-803, 608-638; OSSymbol.cpp:382-404.
 * Allocator and serialized-lock results are explicit function ABI arguments.
 * PAC production is checked separately against the existing QARMA primitive. */
#include <stdint.h>
#include <string.h>

static void p64(uint8_t *p, uint64_t x) { memcpy(p, &x, 8); }
static void p32(uint8_t *p, uint32_t x) { memcpy(p, &x, 4); }

void metaclass_model(uint8_t meta[40], uint8_t context[32],
    uint8_t classes[80], uint8_t expansion[24], uint64_t meta_address,
    uint64_t class_array, uint64_t expansion_address, uint64_t name,
    uint64_t identifier, uint64_t signed_derived_vptr, uint64_t *accounting,
    uint64_t allocator_sp, uint64_t stack_results[2])
{
    /* preModLoad, after successful serialized IOLock and zero allocations. */
    memset(context, 0, 32);
    memset(classes, 0, 80);
    p64(context + 24, class_array);
    p32(context + 12, 10);
    p64(context, identifier);
    *accounting += sizeof(uint64_t) * 10 + 32;
    /* Real nested allocator unwind, then base OSMetaClass registration. */
    memset(expansion, 0, 24);
    stack_results[0] = allocator_sp + 16;
    p64(meta + 8, expansion_address);
    p64(meta + 24, name);
    p64(classes, meta_address);
    p32(context + 16, 1);
    stack_results[1] = stack_results[0] + 80;
    /* Compiler-generated derived metaclass constructor store. */
    p64(meta, signed_derived_vptr);
}
