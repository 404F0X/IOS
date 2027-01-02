/* IOMediaBSDClient::createNodes / MinorTable::insert, first ordinary disk.
 * Public correspondence: IOStorageFamily e45fbe30, IOMediaBSDClient.cpp
 * 506-600, 3513-3640. Ordering and field widths follow the two iPad KCs.
 *
 * The caller owns the storage and supplies identity tokens for successful
 * allocations and devfs calls. Tokens are copied, never dereferenced. This
 * function does not create an IOService, perform retain or publish a node.
 * Its return status describes the projection, not a driver return code.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { ADD_COUNT = 64, SLOT_SIZE = 80, STORE_CAP = 24 };
enum { MISSING_CLIENT = 1, MISSING_NAME = 2, MISSING_BLOCK_NODE = 4,
       MISSING_CHAR_NODE = 8, UNSUPPORTED = 16 };

struct registration_input {
    uint64_t media, client, name_storage, block_node, char_node, preferred_size;
    uint32_t major, anchor;
    const char *slice;
};

struct effect {
    uint64_t offset, size, value;
};

struct registration {
    uint32_t dev, minor, bucket_bytes, capacity;
    char name[64], raw_name[64];
    uint8_t slot[SLOT_SIZE];
    uint64_t store_count;
    struct effect stores[STORE_CAP];
};

static void put(struct registration *out, unsigned offset, unsigned size, uint64_t value)
{
    out->stores[out->store_count++] = (struct effect){offset, size, value};
    for (unsigned i = 0; i < size; ++i)
        out->slot[offset + i] = (uint8_t)(value >> (8 * i));
}

int apfs_nx_minor_registration(const struct registration_input *in, struct registration *out)
{
    if (!in || !out || !in->slice || !in->media || !in->preferred_size || in->major > 255)
        return UNSUPPORTED;
    unsigned missing = (!in->client ? MISSING_CLIENT : 0) |
                       (!in->name_storage ? MISSING_NAME : 0) |
                       (!in->block_node ? MISSING_BLOCK_NODE : 0) |
                       (!in->char_node ? MISSING_CHAR_NODE : 0);
    if (missing)
        return (int)missing;

    /* New table, no update of an orphaned slot. The caller's retained
     * geometry fixture has only one entry and is never grown in place. */
    *out = (struct registration){0};
    out->minor = 0;
    out->bucket_bytes = ADD_COUNT * SLOT_SIZE;
    out->capacity = ADD_COUNT;
    out->dev = (in->major << 24) | out->minor;
    int len = snprintf(out->name, sizeof(out->name), "disk%u%s", in->anchor, in->slice);
    if (len < 0 || (size_t)len + 2 > sizeof(out->raw_name))
        return UNSUPPORTED;
    out->raw_name[0] = 'r';
    memcpy(out->raw_name + 1, out->name, (size_t)len + 1);

    /* The paired vector stores zero the tail first. Keep all stores even
     * when the byte just cleared is written back with the same value. */
    const unsigned zero_order[] = {48, 56, 64, 72, 16, 24, 32, 40, 0, 8};
    for (unsigned i = 0; i < sizeof(zero_order) / sizeof(zero_order[0]); ++i)
        put(out, zero_order[i], 8, 0);
    put(out, 0, 1, out->slot[0] | 1u);
    put(out, 0, 1, out->slot[0] & ~2u);
    put(out, 0, 1, out->slot[0] & ~4u);
    put(out, 4, 4, in->anchor);
    put(out, 8, 8, in->client);
    put(out, 16, 8, in->media);
    put(out, 24, 8, in->name_storage);
    put(out, 32, 8, in->preferred_size);
    put(out, 40, 8, in->block_node);
    put(out, 48, 8, 0);              /* bdevOpen, bdevOpenLevel */
    put(out, 56, 8, in->char_node);
    put(out, 64, 8, 0);              /* cdevOpen, cdevOpenLevel */
    put(out, 72, 2, 0);              /* cdevOptions */
    return 0;
}
