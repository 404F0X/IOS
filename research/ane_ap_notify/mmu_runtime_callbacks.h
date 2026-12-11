#ifndef ANE_MMU_RUNTIME_CALLBACKS_H
#define ANE_MMU_RUNTIME_CALLBACKS_H
#include <stddef.h>
#include <stdint.h>

/* Return nonzero only when the caller's own Bus supplies the operation.
 * invoke executes an external callee; result may be NULL for ignored X0.
 * The allocator wrapper A575C itself requests 16 bytes from native 9F4A0.
 * No allocator/mutex return or memory content is synthesized by this model. */
typedef int (*ane_cb_read)(void *, uint64_t pc, uint64_t address,
                          size_t width, unsigned char *bytes);
typedef int (*ane_cb_write)(void *, uint64_t pc, uint64_t address,
                           size_t width, const unsigned char *bytes);
typedef int (*ane_cb_invoke)(void *, uint64_t pc, uint64_t target,
                            uint64_t x0, uint64_t *result);
typedef struct {
    void *context;
    ane_cb_read read;
    ane_cb_write write;
    ane_cb_invoke invoke;
} ane_callback_bus;
typedef struct {
    uint64_t x0, head_slot, node, existing_nodes, stop_pc, stop_address;
    uint32_t completed, stop_kind; /* 1=read, 2=write, 3=callee */
} ane_callback_result;

/* Target 955BC algorithm, excluding stack save/restore and compiler tail.
 * Invalid event classes return W0=80000001 exactly as 955CC..955E8.
 * Memory/callee failures preserve all earlier writes and report strict stop. */
int ane_callback_register(const ane_callback_bus *, uint64_t callback,
                          uint32_t event_class, ane_callback_result *);
/* Resume a saved 955F4 frame: X0=callback, X9=table, W8=index. */
int ane_callback_register_resume955f4(const ane_callback_bus *, uint64_t callback,
                                    uint64_t table, uint32_t index,
                                    ane_callback_result *);
#endif
