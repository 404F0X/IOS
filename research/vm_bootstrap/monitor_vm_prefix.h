#ifndef VM_MONITOR_VM_PREFIX_H
#define VM_MONITOR_VM_PREFIX_H
#include "monitor_boot_recipient.h"

enum vm_monitor_vm_dependency {
    VM_PREFIX_NONE,VM_PREFIX_PUBLIC_BOOT_LIMIT,VM_PREFIX_AP_HOLE,
    VM_PREFIX_CONFIG_HOLE,VM_PREFIX_MONITOR_HOLE,VM_PREFIX_PRIVATE_HOLE
};
enum { VM_PREFIX_GLOBALS=17,VM_PREFIX_STACK_BYTES=0xc0 };
extern const uint64_t vm_monitor_vm_prefix_globals[VM_PREFIX_GLOBALS];
typedef struct {
    arm_vm_handoff_result vm;
    uint64_t sp,boot_reads,config_reads,monitor_reads,private_reads,writes,written_bytes,missing,width;
    unsigned char globals[VM_PREFIX_GLOBALS*8],globals_written[VM_PREFIX_GLOBALS*8];
    unsigned char stack[VM_PREFIX_STACK_BYTES],stack_written[VM_PREFIX_STACK_BYTES];
    unsigned allow_software_tail,dependency;
    int status;
} vm_monitor_vm_prefix_result;

/* VM..LAYOUT only. X1 selects the current AP recipient BootArgs; X0 and saved
 * registers are explicit software ABI inputs. Scratch stack is [sp-C0,sp).
 * Default allow_software_tail=0 admits the public 736 bytes only and stops at
 * the actual BootArgs+478 read. A nonzero flag explicitly admits the caller's
 * copied software trailer. All AP/config/private reads require coverage.
 * monitor_virtual is used only for the shared region count/rows read by the
 * existing libsptm_phystokv. It supplies no successful service or mapping.
 * globals/masks use vm_monitor_vm_prefix_globals order; values remain private.
 * Link this file, monitor_boot_recipient.c, monitor_kernel_copy.c,
 * monitor_regions.c and arm_vm_handoff.c. */
int vm_monitor_vm_prefix(vm_monitor_boot_recipient_result *ap,
    const unsigned char config[0x90],const unsigned char config_written[0x90],
    vm_monitor_read monitor_virtual,void *context,const mapper_word registers[31],
    mapper_word sp,unsigned allow_software_tail,vm_monitor_vm_prefix_result *out);
#endif
