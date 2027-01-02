#ifndef VM_MONITOR_TREE_H
#define VM_MONITOR_TREE_H
#include <stddef.h>
#include <stdint.h>

/* Return the number of contiguous readable bytes, stopping at the first hole.
 * The parser never reads beyond capacity or beyond the serialized root. */
typedef size_t (*vm_monitor_tree_read)(void *, uint64_t, void *, size_t);
enum vm_monitor_tree_status {
    VM_MONITOR_TREE_OK = 0, VM_MONITOR_TREE_SHORT = 1,
    VM_MONITOR_TREE_EXTENT = 2, VM_MONITOR_TREE_INVALID = 3
};
struct vm_monitor_tree_result {
    uint64_t consumed, nodes, properties, root_children, models, template_markers;
    uint64_t failed_address, failed_width, byte_hash;
    char root[64], model[128];
};
/* allow_template_markers masks property length bit31 in on-disk templates.
 * Runtime trees reject that marker. model is the root's model, if present.
 * Strings are bounded diagnostic displays; structural traversal uses full sizes.
 * byte_hash is FNV-1a of the consumed wire bytes, including actual padding. */
int vm_monitor_tree(vm_monitor_tree_read read, void *context, uint64_t base,
                    uint64_t capacity, int allow_template_markers,
                    struct vm_monitor_tree_result *result);

/* Validate exactly one complete serialized root, then copy source and clear
 * bit31 only in its actual property-length words. Source/out must not overlap.
 * Failure leaves out untouched and preserves the parser's source offsets.
 * For trailing bytes, failed_address/width identify the unconsumed suffix;
 * for insufficient room they identify the missing output interval instead.
 * Result counts/hash describe the original source, including marker count.
 */
int vm_monitor_tree_project(const unsigned char *source, size_t length,
                            unsigned char *out, size_t room,
                            struct vm_monitor_tree_result *result);
#endif
