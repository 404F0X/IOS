/*
 * Scalar completion of the normal first writable block-device dkopen.
 * The initial MinorSlot and the previously computed block update are inputs.
 * The IOMedia::open result is supplied at the callback boundary.
 */
#include <stdint.h>
#include <string.h>

enum {
    MINOR_SIZE = 0x50,
    MINOR_ASSIGNED = 1,
    MINOR_OBSOLETE = 2,
    MINOR_ORPHANED = 4,
    BDEV_OPEN = 0x30,
    BDEV_LEVEL = 0x34,
    CDEV_OPEN = 0x40,
    CDEV_LEVEL = 0x44,
    ACCESS_NONE = 0,
    BSD_EBUSY = 16,
};

struct dkopen_block_update {
    uint32_t bdev_count_before, bdev_count_after;
    uint32_t bdev_level_before, bdev_level_after;
};

struct dkopen_outcome {
    uint8_t call_record[MINOR_SIZE];
    uint8_t record[MINOR_SIZE];
    int32_t error;
};

static uint32_t read32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
        ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static void write32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

int apfs_nx_dkopen_outcome_reference(const uint8_t initial[MINOR_SIZE],
    const struct dkopen_block_update *update, uint32_t media_opened, struct dkopen_outcome *out)
{
    uint32_t before_count = read32(initial + BDEV_OPEN);
    uint32_t before_level = read32(initial + BDEV_LEVEL);

    if ((initial[0] & (MINOR_ASSIGNED | MINOR_OBSOLETE | MINOR_ORPHANED)) != MINOR_ASSIGNED ||
        before_count || before_level != ACCESS_NONE ||
        read32(initial + CDEV_OPEN) || read32(initial + CDEV_LEVEL) != ACCESS_NONE ||
        update->bdev_count_before != before_count || update->bdev_count_after != before_count + 1 ||
        update->bdev_level_before != before_level || update->bdev_level_after == ACCESS_NONE ||
        media_opened > 1) {
        return 1;
    }

    memcpy(out->call_record, initial, MINOR_SIZE);
    write32(out->call_record + BDEV_OPEN, update->bdev_count_after);
    write32(out->call_record + BDEV_LEVEL, update->bdev_level_after);
    memcpy(out->record, out->call_record, MINOR_SIZE);
    out->error = 0;

    if (!media_opened) {
        /* With the state lock retaken, undo the block open on this assigned slot. */
        uint32_t count = read32(out->record + BDEV_OPEN);
        write32(out->record + BDEV_OPEN, count - 1);
        write32(out->record + BDEV_LEVEL, before_level);
        out->error = BSD_EBUSY;
    }
    return 0;
}
