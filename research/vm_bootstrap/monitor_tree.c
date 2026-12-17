#include "monitor_tree.h"
#include <string.h>

typedef struct {
    vm_monitor_tree_read read;
    void *context;
    uint64_t base, capacity;
    struct vm_monitor_tree_result *out;
} Tree;

static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int take(Tree *tree, unsigned char *data, size_t width)
{
    struct vm_monitor_tree_result *out = tree->out;
    uint64_t remaining = tree->capacity - out->consumed;
    size_t request = remaining < width ? (size_t)remaining : width;
    size_t got = request ? tree->read(tree->context, tree->base + out->consumed,
                                     data, request) : 0;
    if (got > request) return VM_MONITOR_TREE_INVALID;
    for (size_t i = 0; i < got; ++i) {
        out->byte_hash ^= data[i];
        out->byte_hash *= UINT64_C(1099511628211);
    }
    out->consumed += got;
    if (got < width) {
        out->failed_address = tree->base + out->consumed;
        out->failed_width = width - got;
        return got < request ? VM_MONITOR_TREE_SHORT : VM_MONITOR_TREE_EXTENT;
    }
    return VM_MONITOR_TREE_OK;
}

int vm_monitor_tree(vm_monitor_tree_read read, void *context, uint64_t base,
                    uint64_t capacity, int allow_template_markers,
                    struct vm_monitor_tree_result *out)
{
    Tree tree = {read, context, base, capacity, out};
    uint64_t pending = 1;
    unsigned char data[64];
    int status;
    if (!out) return VM_MONITOR_TREE_INVALID;
    memset(out, 0, sizeof(*out));
    out->byte_hash = UINT64_C(14695981039346656037);
    if (!read || base > UINT64_MAX - capacity) return VM_MONITOR_TREE_INVALID;
    /* ADT is preorder: pending accounts for every outstanding child without
     * recursion, allocation, guessed padding, or reading a second root. */
    while (pending) {
        uint32_t properties, children;
        int root = out->nodes == 0, has_name = 0;
        status = take(&tree, data, 8);
        if (status) return status;
        properties = le32(data);
        children = le32(data + 4);
        if (root) out->root_children = children;
        ++out->nodes;
        pending = pending - 1 + children;
        for (uint32_t index = 0; index < properties; ++index) {
            char name[33];
            uint32_t length, left;
            char *display = NULL;
            size_t display_size = 0, copied = 0;
            status = take(&tree, data, 36);
            if (status) return status;
            memcpy(name, data, 32);
            name[32] = 0;
            length = le32(data + 32);
            if (length & UINT32_C(0x80000000)) {
                if (!allow_template_markers) return VM_MONITOR_TREE_INVALID;
                ++out->template_markers;
                length &= UINT32_C(0x7fffffff);
            }
            if (!strcmp(name, "name")) {
                if (has_name++) return VM_MONITOR_TREE_INVALID;
                if (root) { display = out->root; display_size = sizeof(out->root); }
            }
            if (!strcmp(name, "model")) {
                ++out->models;
                if (root) { display = out->model; display_size = sizeof(out->model); }
            }
            left = length;
            while (left) {
                size_t width = left < sizeof(data) ? left : sizeof(data);
                status = take(&tree, data, width);
                if (status) return status;
                if (display && copied < display_size - 1) {
                    size_t count = width < display_size - 1 - copied ?
                                   width : display_size - 1 - copied;
                    memcpy(display + copied, data, count);
                    copied += count;
                }
                left -= (uint32_t)width;
            }
            status = take(&tree, data, (4 - (length & 3)) & 3);
            if (status) return status;
            ++out->properties;
        }
        if (!has_name) return VM_MONITOR_TREE_INVALID;
    }
    return VM_MONITOR_TREE_OK;
}
