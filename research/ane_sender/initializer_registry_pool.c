/* Public-XNU-shaped producer prefix; it never supplies zone or bucket memory. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

void pool_metaclass_fields(unsigned char object[0x28], uint64_t signed_vtable)
{
    uint64_t parent = UINT64_C(0xfffffe000aba1990);
    uint32_t size = 32, count = 0;
    memcpy(object, &signed_vtable, 8);
    memcpy(object + 0x10, &parent, 8);
    memcpy(object + 0x20, &size, 4);
    memcpy(object + 0x24, &count, 4);
}

uint32_t pool_expansion_alloc_flags(uint32_t flags)
{
    return (flags & 0x10) ? 4 : 0x8004;
}

size_t pool_kalloc_sizes_and_first_name(uint32_t sizes[22], char name[32])
{
    uint32_t size = 32, step = 16;
    sizes[0] = size / 2;
    sizes[1] = size;
    for (unsigned i = 0; i < 10; ++i) {
        sizes[2 + i * 2] = size + step;
        sizes[3 + i * 2] = size + step * 2;
        step *= 2;
        size += step;
    }
    return (size_t)snprintf(name, 32, "%s.%u", "kalloc", sizes[0]);
}
