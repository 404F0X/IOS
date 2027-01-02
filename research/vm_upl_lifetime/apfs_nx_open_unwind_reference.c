#include <stddef.h>
#include <stdint.h>

typedef int (*read_memory)(void *, uint64_t, void *, size_t);
typedef int (*write_memory)(void *, uint64_t, const void *, size_t);

enum {
    NI_VP = 0x28,
    V_FLAG = 0x54,
    VNAMEDSTREAM = 1u << 22,
    OPEN_MODE = 0x13,
    OPEN_EBUSY = 16
};

#define VNODE_PUT UINT64_C(0xfffffe00081a1b24)
#define PUT_CONTINUATION UINT64_C(0xfffffe00081cbed0)
#define OPEN_CONTINUATION UINT64_C(0xfffffe00081a96ec)

struct open_unwind_pending {
    uint64_t vnode;
    uint64_t put_entry;
    uint64_t put_return;
    uint32_t open_errno;
};

struct open_unwind_result {
    uint64_t return_pc;
    uint32_t error;
    uint32_t retry;
};

/* vn_open_auth's ordinary non-creating VNOP_OPEN failure, up to vnode_put. */
int
apfs_nx_open_unwind_prepare(uint64_t nameidata, uint64_t vnode,
    uint32_t fmode, uint32_t open_errno, read_memory read, write_memory write,
    void *memory, struct open_unwind_pending *pending)
{
    uint32_t vnode_flags;
    const uint64_t cleared = 0;

    if (fmode != OPEN_MODE || open_errno != OPEN_EBUSY) {
        return 0;
    }
    if (!write(memory, nameidata + NI_VP, &cleared, sizeof(cleared)) ||
        !read(memory, vnode + V_FLAG, &vnode_flags, sizeof(vnode_flags)) ||
        (vnode_flags & VNAMEDSTREAM)) {
        return 0;
    }
    pending->vnode = vnode;
    pending->put_entry = VNODE_PUT;
    pending->put_return = PUT_CONTINUATION;
    pending->open_errno = open_errno;
    return 1;
}

int
apfs_nx_open_unwind_finish(const struct open_unwind_pending *pending,
    uint32_t vnode_put_result, struct open_unwind_result *result)
{
    if (pending->put_return != PUT_CONTINUATION ||
        pending->open_errno != OPEN_EBUSY) {
        return 0;
    }
    /* The epilogue takes its return value from the saved VNOP_OPEN error. */
    (void)vnode_put_result;
    result->return_pc = OPEN_CONTINUATION;
    result->error = pending->open_errno;
    result->retry = 0;
    return 1;
}
