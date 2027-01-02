/* Own-Bus oracle only: no guest memory, VM state, or target return injection. */
#include "../apfs_pageout/zone_random_seed_readable.c"

void ane_seed_sequence(const uint8_t entropy[64], U nonce, unsigned count,
    RandomResult *result, uint8_t *outputs)
{
    uint8_t empty[1] = {0};
    zone_random_reference(entropy, nonce, result);
    if (count) memcpy(outputs, result->random, 8);
    for (unsigned i = 1; i < count; i++) {
        hmac(result->key, result->value, 32, result->value);
        memcpy(result->random, result->value, 8);
        memcpy(outputs + 8*i, result->random, 8);
        update(result->key, result->value, empty, 0);
    }
}
