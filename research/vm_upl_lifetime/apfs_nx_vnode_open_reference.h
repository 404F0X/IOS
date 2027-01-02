#ifndef APFS_NX_VNODE_OPEN_REFERENCE_H
#define APFS_NX_VNODE_OPEN_REFERENCE_H

#include <stddef.h>
#include <stdint.h>

typedef int (*read_memory)(void *, uint64_t, void *, size_t);
typedef int (*write_memory)(void *, uint64_t, const void *, size_t);

struct vnode_open_reference {
    uint64_t vnode, thread;
    uint64_t nameidata, attributes, output_slot;
    uint32_t fmode;
    int32_t vn_open_result, d_open_result;
};

enum open_reference_stage {
    GET_IO_REFERENCE = 1,
    GET_OPEN_REFERENCES,
    PUBLISH_OPEN_VNODE,
    PUT_IO_REFERENCE,
    COUNT_SUCCESSFUL_DEVICE_OPEN,
    SET_MOUNTED,
    CLEAR_MOUNTED,
};

int apfs_nx_vnode_open_reference(unsigned stage,
    const struct vnode_open_reference *in, read_memory read, write_memory write,
    void *context);

#endif
