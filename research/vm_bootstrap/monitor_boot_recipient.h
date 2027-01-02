#ifndef VM_MONITOR_BOOT_RECIPIENT_H
#define VM_MONITOR_BOOT_RECIPIENT_H
#include "monitor_kernel_copy.h"

enum vm_monitor_boot_global {
    VM_BOOT_GLOBAL_BOOT_POINTER,VM_BOOT_GLOBAL_ARGS_POINTER,
    VM_BOOT_GLOBAL_ARGS_C8,VM_BOOT_GLOBAL_ARGS_18
};
typedef struct {
    vm_monitor_kernel_copy_result copy;
    uint64_t sp,fp,reads,writes,written_bytes,missing,width;
    unsigned char boot[0x480],args[0x188],globals[32],stack[16];
    unsigned char boot_written[0x480],args_written[0x188],globals_written[32],stack_written[16];
    int status;
} vm_monitor_boot_recipient_result;

/* One private recipient, initialized with explicit fill. Source X1 is derived
 * from this physical view's SPTM-ro header: header-4000+58258. X2 is this
 * invocation's publication_address. sp/fp are explicit software COPY inputs.
 * All destination and memcpy stack bytes, and per-byte actual write masks,
 * remain in out even at a source hole. No exit snapshot or register journal
 * is needed. Four globals are stored little-endian in the enum order above.
 * Dependencies: monitor_kernel_copy.c, monitor_regions.c, arm_vm_handoff.c. */
int vm_monitor_boot_recipient(vm_monitor_read physical,void *context,
    uint64_t count_pa,uint64_t rows_pa,uint64_t ro_header,uint64_t publication_address,
    uint64_t sp,uint64_t fp,unsigned char fill,vm_monitor_boot_recipient_result *out);

/* vm_monitor_read ABI over the completed or partial private recipient.
 * Preflight requires every byte's write mask; a hole changes no output bytes
 * and records the first uncovered byte in missing/width (width=1). */
int vm_monitor_boot_recipient_read(void *out,uint64_t address,void *data,size_t width);
#endif
