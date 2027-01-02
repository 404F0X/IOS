/* Readable model of the target's16KiB, three-level mapping component.
 * Scope: the two actual boot mapping ranges, requiring at most two child
 * tables. The software table-backing translation is an explicit input. */
#include <stdint.h>
#include <string.h>

#define WORDS 2048
#define MASK UINT64_C(0x3ffffffc000)
typedef struct { uint64_t root[16], arena[2 * WORDS], used; } Mapping;

uint64_t ane_mapping_attributes(uint32_t flags)
{
    uint64_t kind, access, result;
    const unsigned memory = flags & 0xff00, permissions = flags & 0x3f;
    switch (memory) {
    case 0: return 0;
    case 0x100: kind = 0x401; break;
    case 0x200: kind = 0x405; break;
    case 0x400: kind = 0x409; break;
    case 0x800: kind = 0x411; break;
    case 0x1000: kind = 0x415; break;
    case 0x2000: kind = 0x40d; break;
    default: return UINT64_MAX;
    }
    switch (permissions) {
    case 0: return 0;
    case 1: access = UINT64_C(0x60000000000080); break;
    case 3: access = UINT64_C(0x60000000000000); break;
    case 5: access = 0x80; break;
    case 9: access = UINT64_C(0x600000000000c0); break;
    case 11: access = UINT64_C(0x200000000000c0); break;
    case 0x1b: access = UINT64_C(0x60000000000040); break;
    case 0x2d: access = 0xc0; break;
    default: return UINT64_MAX;
    }
    result = kind | access;
    if (memory == 0x100) {
        switch (flags & 0xc0) {
        case 0x80: result |= 0x200; break;
        case 0xc0: result |= 0x300; break;
        case 0: if (!(flags & 4)) result |= 0x200; break;
        default: break;
        }
    }
    return result | (((uint64_t)flags << 31) & UINT64_C(0x780000000000000));
}

void ane_mapping_init(Mapping *m, const uint64_t *root)
{
    memcpy(m->root, root, sizeof(m->root));
    memset(m->arena, 0xcc, sizeof(m->arena));
    m->used = 0;
}

static uint64_t *descend(Mapping *m, uint64_t *entry, unsigned child_shift,
                         uint64_t arena_va, uint64_t offset)
{
    if (!(*entry & 2)) {
        if (m->used == 2) return 0;
        uint64_t *table = m->arena + m->used * WORDS;
        const uint64_t base = *entry & MASK;
        uint64_t control = *entry & UINT64_C(0xfff0000000000ffd);
        if (child_shift == 14) control |= 2;
        for (unsigned i = 0; i < WORDS; ++i)
            table[i] = ((base + ((uint64_t)i << child_shift)) & MASK) | control;
        *entry = (arena_va + m->used++ * 0x4000 + offset) | 0x403;
    }
    uint64_t index = (((*entry & MASK) - offset) - arena_va) / 0x4000;
    return index < m->used ? m->arena + index * WORDS : 0;
}

/* Native wrapper errors are represented by their original u32 values.
 *96 identifies a reference-model path outside this explicitly bounded model. */
uint32_t ane_mapping_range(Mapping *m, uint64_t va_page, uint64_t pa_page,
                           uint64_t count, uint32_t flags, uint64_t arena_va,
                           uint64_t offset)
{
    if (va_page + count > (UINT64_C(1) << 26)) return 0x8000000b;
    uint64_t attributes = ane_mapping_attributes(flags);
    if (attributes == UINT64_MAX) return 0x80000000;
    for (uint64_t n = 0; n < count; ++n) {
        const uint64_t va = (va_page + n) << 14;
        const unsigned root_index = va >> 36;
        if (root_index >= 16) return 96;
        uint64_t *middle = descend(m, &m->root[root_index], 25, arena_va, offset);
        if (!middle) return 96;
        uint64_t *leaf = descend(m, &middle[(va >> 25) & 2047], 14, arena_va, offset);
        if (!leaf) return 96;
        leaf[(va >> 14) & 2047] = (((pa_page + n) << 14) & MASK) | attributes | 2;
    }
    return 0;
}

uint64_t ane_mapping_pages(uint64_t begin, uint64_t end)
{
    return (end - begin + 0x3fff) >> 14;
}
