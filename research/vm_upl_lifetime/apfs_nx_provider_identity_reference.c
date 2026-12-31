/* Fresh detached IOService identity. Registry initialization publishes
 * a zeroed ExpansionData allocation and its initialized recursive lock.
 * The independent IOService allocation already owns the zero cache fields.
 *
 * XNU IORegistryEntry.cpp:63-68,195-198,289-303,1710-1752;
 * IOService.cpp:1338-1360; IOLib.cpp:1206-1227; OSObject.cpp:295-341.
 */
#include <stdint.h>
#include <string.h>

enum {
    SERVICE_BYTES = 0x88,
    EXPANSION_BYTES = 0x20,
    REGISTRY_RESERVED = 0x10,
    PROVIDER = 0x30,
    PROVIDER_GENERATION = 0x38,
    REGISTRY_GENERATION = 0x10
};

struct provider_identity {
    uint64_t provider;
    uint32_t registry_generation, provider_generation;
};

static uint64_t read_le(const uint8_t *bytes, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

static void write_pointer(uint8_t *bytes, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
}

int apfs_nx_provider_identity_init(uint8_t service[SERVICE_BYTES],
    uint8_t expansion[EXPANSION_BYTES], uint64_t expansion_address, uint64_t lock)
{
    if (!service || !expansion || !expansion_address || !lock ||
        read_le(service + REGISTRY_RESERVED, 8) || read_le(service + PROVIDER, 8) ||
        read_le(service + PROVIDER_GENERATION, 4))
        return 1;

    memset(expansion, 0, EXPANSION_BYTES);
    write_pointer(service + REGISTRY_RESERVED, expansion_address);
    write_pointer(expansion, lock);
    return 0;
}

int apfs_nx_provider_identity_get(const uint8_t service[SERVICE_BYTES],
    const uint8_t expansion[EXPANSION_BYTES], uint64_t expansion_address,
    struct provider_identity *out)
{
    if (!service || !expansion || !out || !expansion_address ||
        read_le(service + REGISTRY_RESERVED, 8) != expansion_address)
        return 1;

    const uint32_t generation = (uint32_t)read_le(expansion + REGISTRY_GENERATION, 4);
    const uint32_t cached_generation = (uint32_t)read_le(service + PROVIDER_GENERATION, 4);
    if (generation || cached_generation != generation)
        return 1;

    const uint64_t provider = read_le(service + PROVIDER, 8);
    if (provider)
        return 1;
    *out = (struct provider_identity){provider, generation, cached_generation};
    return 0;
}
