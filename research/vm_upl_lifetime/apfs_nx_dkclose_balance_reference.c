/* Ordinary final block-device dkclose. IOStorageFamily e45fbe30
 * IOMediaBSDClient.cpp:1089-1215; the saved KC gives MinorSlot offsets.
 * The caller hands in a selected slot and a preferred-block-size result.
 * This function projects the slot and call ABI without changing its input
 * or performing IOKit operations. The last return value is conditional on
 * the ordinary downstream calls returning.
 */
#include <stdint.h>
#include <string.h>

enum {
    MINOR_SLOT_SIZE = 0x50,
    MINOR_ASSIGNED = 1,
    MINOR_OBSOLETE = 2,
    MINOR_ORPHANED = 4,
    DEVICE_TYPE_MASK = 0xf000,
    BLOCK_DEVICE = 0x6000,
    SHARED_WRITER_ACCESS = 7,
    ACCESS_NONE = 0,
    NEED_CLIENT = 1,
    NEED_MEDIA = 2,
    SLOT_CLIENT = 0x08,
    SLOT_MEDIA = 0x10,
    SLOT_BLOCK_SIZE = 0x20,
    SLOT_BLOCK_OPEN_COUNT = 0x30,
    SLOT_BLOCK_OPEN_LEVEL = 0x34,
    SLOT_CHAR_OPEN_COUNT = 0x40,
    SLOT_CHAR_OPEN_LEVEL = 0x44,
};

struct dkclose_balance {
    unsigned char slot[MINOR_SLOT_SIZE];
    uint64_t previous_block_size, preferred_block_size, media, client;
    uint32_t device, options, previous_access, remaining_access;
    uint32_t previous_open_count, remaining_open_count;
    uint32_t blockers, call_ready, errno_after_completion;
};

static uint64_t load_le(const unsigned char *data, unsigned size)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i)
        value |= (uint64_t)data[i] << (i * 8);
    return value;
}

static void store_le(unsigned char *data, unsigned size, uint64_t value)
{
    for (unsigned i = 0; i < size; ++i)
        data[i] = (unsigned char)(value >> (i * 8));
}

int apfs_nx_dkclose_balance_reference(const unsigned char *slot,
    uint32_t device, uint32_t device_type, uint64_t preferred_block_size,
    struct dkclose_balance *out)
{
    if (!slot || !out || (device_type & DEVICE_TYPE_MASK) != BLOCK_DEVICE)
        return 0;

    unsigned flags = slot[0];
    uint32_t block_open = (uint32_t)load_le(slot + SLOT_BLOCK_OPEN_COUNT, 4);
    uint32_t block_access = (uint32_t)load_le(slot + SLOT_BLOCK_OPEN_LEVEL, 4);
    uint32_t char_open = (uint32_t)load_le(slot + SLOT_CHAR_OPEN_COUNT, 4);
    uint32_t char_access = (uint32_t)load_le(slot + SLOT_CHAR_OPEN_LEVEL, 4);
    if ((flags & (MINOR_ASSIGNED | MINOR_OBSOLETE | MINOR_ORPHANED)) != MINOR_ASSIGNED ||
        block_open != 1 || block_access != SHARED_WRITER_ACCESS ||
        char_open || char_access != ACCESS_NONE)
        return 0;

    *out = (struct dkclose_balance){0};
    memcpy(out->slot, slot, sizeof(out->slot));
    out->previous_block_size = load_le(slot + SLOT_BLOCK_SIZE, 8);
    out->preferred_block_size = preferred_block_size;
    out->device = device;

    /* DK_ADD_ACCESS treats None as the identity. */
    out->previous_access = block_access;
    out->previous_open_count = block_open + char_open;
    store_le(out->slot + SLOT_BLOCK_SIZE, 8, preferred_block_size);
    store_le(out->slot + SLOT_BLOCK_OPEN_COUNT, 4, 0);
    store_le(out->slot + SLOT_BLOCK_OPEN_LEVEL, 4, ACCESS_NONE);
    out->remaining_access = char_access;
    out->remaining_open_count = char_open;

    /* The occupied ordinary slot stays in the table. Both references would
     * be retained before dropping the state lock and calling media->close. */
    out->media = load_le(slot + SLOT_MEDIA, 8);
    out->client = load_le(slot + SLOT_CLIENT, 8);
    out->options = 0;
    if (!out->client)
        out->blockers |= NEED_CLIENT;
    if (!out->media)
        out->blockers |= NEED_MEDIA;
    out->call_ready = !out->blockers;
    out->errno_after_completion = 0;
    return 1;
}
