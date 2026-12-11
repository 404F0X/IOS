/* Independent public-source model: IOService.cpp:8287..8318,
 * OSArray.cpp:394..401. Inputs are extracted from the constructed component. */
#include <stdint.h>
#include <stddef.h>

uint64_t registry_memory_get(uint64_t property_key, uint64_t requested_key,
                            uint64_t property_value, uint64_t array_identity,
                            uint32_t count, const uint64_t *items,
                            uint32_t index)
{
    if (property_key != requested_key || property_value != array_identity)
        return 0;
    return index < count ? items[index] : 0;
}

/* The range->map call is reached exactly when the above lookup succeeds.
 * No kernel_task or map address is supplied by this model. */
int registry_memory_calls_map(uint64_t range)
{
    return range != 0;
}
