/* Software host ABI for the original eiln/ane request constructor.
 * This file supplies no Linux object, DMA mapping, or native MMIO state.
 * The marked sections are replaced by exact pinned upstream source slices. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>

typedef uint32_t u32;
typedef uint64_t dma_addr_t;
typedef uint32_t __u32;
typedef uint64_t __u64;
/*@UAPI@*/
/*@REQUEST@*/
/*@BUFFER_ROLES@*/

/* Only the members referenced by the unchanged constructor are supplied. */
struct ane_bo { u32 npages; dma_addr_t iova; };
struct ane_device { unsigned long shift; int engine_lock; };
struct drm_device { struct ane_device *dev_private; };
struct drm_file { int unused; };
struct bridge_bo { u32 handle, npages; dma_addr_t iova; };
struct bridge_result {
    int captured, lock_depth, enqueue_calls, execute_calls;
    struct ane_request request;
};
static struct bridge_bo *buffers;
static size_t buffer_count;
static struct bridge_result *result;
static struct ane_bo found;
static struct ane_bo *bo_lookup(struct drm_file *file, u32 handle) {
    (void)file;
    for (size_t n = 0; n < buffer_count; n++) {
        if (buffers[n].handle == handle) {
            found.npages = buffers[n].npages;
            found.iova = buffers[n].iova;
            return &found;
        }
    }
    return NULL;
}
#define lower_32_bits(x) ((u32)(x))
#define round_up(x, y) (((x) + ((__typeof__(x))(y) - 1)) & ~((__typeof__(x))(y) - 1))
static void mutex_lock(int *lock) { (void)lock; result->lock_depth++; }
static void mutex_unlock(int *lock) { (void)lock; result->lock_depth--; }
static int ane_tm_enqueue(struct ane_device *ane, struct ane_request *req) {
    (void)ane;
    result->enqueue_calls++;
    result->request = *req;
    result->captured = 1;
    /* Explicit software handoff: do not report an enqueue or execute success. */
    return -EINPROGRESS;
}
static int ane_tm_execute(struct ane_device *ane, struct ane_request *req) {
    (void)ane; (void)req;
    result->execute_calls++;
    return -ENOSYS;
}
/*@SUBMIT@*/

int community_construct(struct drm_ane_submit *args, struct bridge_bo *bos,
                        size_t count, unsigned long page_shift,
                        struct bridge_result *out) {
    struct ane_device device = { .shift = page_shift, .engine_lock = 0 };
    struct drm_device drm = { .dev_private = &device };
    struct drm_file file = { 0 };
    memset(out, 0, sizeof(*out));
    buffers = bos; buffer_count = count; result = out;
    return ane_submit(&drm, args, &file);
}
