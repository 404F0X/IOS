/*
 * Normal spec_open VBLK -> IOMediaBSDClient dkopen -> IOMedia::open handoff.
 * Offsets for decoding a saved MinorSlot live in the independent checker.
 * The call and provider are external, so there is no d_open return here.
 */
#include <stdint.h>

enum {
    VBLK = 3,
    S_IFBLK = 0x6000,
    FREAD = 0x01,
    FWRITE = 0x02,
    O_SHLOCK = 0x10,
    MINOR_ASSIGNED = 0x01,
    MINOR_OBSOLETE = 0x02,
    MINOR_ORPHANED = 0x04,
    ACCESS_NONE = 0,
    ACCESS_READER = 1,
    ACCESS_READER_WRITER = 3,
    ACCESS_SHARED_LOCK = 4,
    NEED_CLIENT = 1,
    NEED_MEDIA = 2,
    NEED_WRITABLE = 4,
};

struct dkopen_input {
    uint64_t proc;
    uint32_t dev, flags, vnode_type, device_type;
};

struct dkopen_minor {
    uint64_t client, media;
    uint32_t dev_minor, slot_flags;
    uint32_t bdev_count, bdev_level, cdev_count, cdev_level;
};

struct dkopen_request {
    uint64_t media, client;
    uint32_t options, access, level_before, level_after;
    uint32_t bdev_count_before, bdev_count_after;
    uint32_t bdev_level_before, bdev_level_after;
    uint32_t cdev_count, cdev_level;
    uint32_t blockers, call_ready;
};

int apfs_nx_dkopen_reference(const struct dkopen_input *in,
    const struct dkopen_minor *minor, int32_t writable, struct dkopen_request *out)
{
    *out = (struct dkopen_request){0};
    if (in->vnode_type != VBLK || in->device_type != S_IFBLK ||
        in->flags != (FREAD | FWRITE | O_SHLOCK) ||
        (in->dev & 0x00ffffff) != minor->dev_minor ||
        (minor->slot_flags & (MINOR_ASSIGNED | MINOR_OBSOLETE | MINOR_ORPHANED)) != MINOR_ASSIGNED ||
        minor->bdev_count || minor->cdev_count ||
        minor->bdev_level != ACCESS_NONE || minor->cdev_level != ACCESS_NONE ||
        (writable != -1 && writable != 1)) {
        return 1;
    }

    /* spec_open passes a_mode through. dkopen does not use the proc argument. */
    uint32_t access = ACCESS_READER;
    if (in->flags & FWRITE) {
        access |= ACCESS_READER_WRITER;
    }
    if (in->flags & O_SHLOCK) {
        access |= ACCESS_SHARED_LOCK;
    }
    /* The one-time non-APFS upgrade ORs the writer bit that is already set. */

    /*
     * Both old open levels are None. DK_ADD_ACCESS treats None as an
     * identity, so the new combined level and the block level equal access.
     * dkopen increments the block count under the table lock, then drops
     * that lock before passing the request to IOMedia::open.
     */
    out->access = access;
    out->level_before = minor->bdev_level | minor->cdev_level;
    out->level_after = access;
    out->bdev_count_before = minor->bdev_count;
    out->bdev_count_after = minor->bdev_count + 1;
    out->bdev_level_before = minor->bdev_level;
    out->bdev_level_after = access;
    out->cdev_count = minor->cdev_count;
    out->cdev_level = minor->cdev_level;
    out->media = minor->media;
    out->client = minor->client;
    out->options = 0;

    if (!out->client) {
        out->blockers |= NEED_CLIENT;
    }
    if (!out->media) {
        out->blockers |= NEED_MEDIA;
    }
    if (writable == -1) {
        out->blockers |= NEED_WRITABLE;
    }
    out->call_ready = !out->blockers;
    return 0;
}
