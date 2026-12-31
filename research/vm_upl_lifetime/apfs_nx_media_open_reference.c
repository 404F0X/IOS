/* IOMedia's access calculation for the first reader-writer on active,
 * writable media. The open-client collection is empty in this scenario.
 * IOMedia.cpp:33-80, 300-350, 399-445 and IOStorage.h:150-185.
 *
 * The access table comes from the firmware. The result is the candidate
 * for provider negotiation. The caller owns the open and publication.
 */
#include <stdint.h>

enum {
    IO_STORAGE_ACCESS_NONE = 0,
    IO_STORAGE_ACCESS_READER_WRITER = 3,
    IO_STORAGE_ACCESS_SHARED_LOCK = 4,
    IO_STORAGE_ACCESS_INVALID = 0x0d,
    ACCESS_TABLE_SIDE = 8,
    ACCESS_TABLE_BYTES = ACCESS_TABLE_SIDE * ACCESS_TABLE_SIDE
};

struct media_open_input {
    uint32_t request, open_client_count, previous_level, writable, active;
};

struct media_open_candidate {
    uint32_t request, row, column, table_value, aggregate, provider_level, level_changed;
};

static uint32_t access_index(uint32_t access)
{
    return ((access - UINT32_C(1)) >> 1) & (ACCESS_TABLE_SIDE - 1);
}

int apfs_nx_media_open_reference(const struct media_open_input *in,
    const uint8_t table[ACCESS_TABLE_BYTES], struct media_open_candidate *out)
{
    if (!in || !table || !out || in->open_client_count || !in->writable ||
        !in->active || in->previous_level != IO_STORAGE_ACCESS_NONE)
        return 1;

    const uint32_t request = in->request;
    if (request != IO_STORAGE_ACCESS_READER_WRITER &&
        request != (IO_STORAGE_ACCESS_READER_WRITER | IO_STORAGE_ACCESS_SHARED_LOCK))
        return 1;

    /* The empty collection contributes kIOStorageAccessNone before accessIn. */
    const uint32_t row = access_index(request);
    const uint32_t column = access_index(IO_STORAGE_ACCESS_NONE);
    const uint32_t entry = table[row * ACCESS_TABLE_SIDE + column];
    const uint32_t aggregate = ((entry & 7) << 1) + 1;
    if (aggregate == IO_STORAGE_ACCESS_INVALID)
        return 1;

    const uint32_t provider_level = aggregate & IO_STORAGE_ACCESS_READER_WRITER;
    *out = (struct media_open_candidate){
        .request = request,
        .row = row,
        .column = column,
        .table_value = entry,
        .aggregate = aggregate,
        .provider_level = provider_level,
        .level_changed = in->previous_level != provider_level
    };
    return 0;
}
