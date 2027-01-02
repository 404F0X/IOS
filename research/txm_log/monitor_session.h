#ifndef TXM_MONITOR_SESSION_H
#define TXM_MONITOR_SESSION_H
#include "model_layout.h"
#include "monitor_firmware.h"
#include "monitor_account.h"
#include "monitor_range.h"
#include "monitor_globals.h"
#include "monitor_command.h"
#include "monitor_diagnostic_writes.h"
#include "../vm_bootstrap/monitor_cpu_inventory.h"
#include "../vm_bootstrap/monitor_cpu_first.h"
#include "../vm_bootstrap/monitor_arm_timer.h"
#include "../vm_bootstrap/monitor_arm_matrix.h"
#include "../vm_bootstrap/monitor_arm_registration.h"
#include "../vm_bootstrap/monitor_cpu_request.h"
#include "../vm_bootstrap/monitor_boot_origin.h"
#include "../vm_bootstrap/monitor_publication.h"
#include "../vm_bootstrap/monitor_boot_cpu.h"
#include "../vm_bootstrap/monitor_kernel_config.h"
#include "../vm_bootstrap/monitor_boot_recipient.h"
#include "../vm_bootstrap/monitor_vm_prefix.h"
#include "../vm_bootstrap/monitor_tree.h"

typedef struct {
    uint64_t registers[31],sp;
    unsigned compare_tail;
    vm_monitor_vm_prefix_result primary,software;
} txm_session_vm;

typedef struct {
    uint64_t features,extra,list;
    uint32_t records,entries;
    txm_read_scalar list_read;
    void *list_context;
    /* Optional private AP COPY recipient. The caller supplies the software
     * stack and owns the copied data. Never include these bytes in a log. */
    uint64_t ap_sp,ap_fp;
    vm_monitor_boot_recipient_result *ap;
    vm_monitor_current_fields *current_fields;
    txm_session_vm *vm;
    txm_account_result *account;
    txm_account_observe observe_account;
    void *account_context;
    unsigned capture_state;
    txm_global_observer observe_global;
    void *global_context;
    txm_progress_observe observe_progress;
    void *progress_context;
    const vm_monitor_cpu_seed *cpu_seed;
    unsigned project_rows;
    vm_monitor_cpu_row_observer observe_row;
    void *row_context;
    const vm_monitor_pe_seed *pe_seed;
    vm_monitor_pe_observer observe_pe;
    void *pe_context;
    const vm_monitor_identity_seed *identity_seed;
    vm_monitor_pe_observer observe_names;
    void *names_context;
    const vm_monitor_timer_input *timer;
    const vm_monitor_matrix_input *matrix;
    mapper_action_fn request_action;
    void *request_context;
} txm_session_input;

enum txm_session_path {
    TXM_SESSION_PRODUCER=1, TXM_SESSION_KERNEL=2, TXM_SESSION_TXM=4,
    TXM_SESSION_TREE=8, TXM_SESSION_CPU=16, TXM_SESSION_LAYOUT=32, TXM_SESSION_FIRMWARE=64,
    TXM_SESSION_METADATA=128, TXM_SESSION_AP_COPY=256,
    TXM_SESSION_VM_PUBLIC=512, TXM_SESSION_VM_TRAILER=1024, TXM_SESSION_ACCOUNT=2048,
    TXM_SESSION_RANGE=4096, TXM_SESSION_SLOT_FIELDS=8192,
    TXM_SESSION_COMMAND=16384, TXM_SESSION_GLOBALS=32768, TXM_SESSION_ORIGIN=65536,
    TXM_SESSION_CPU_INVENTORY=131072, TXM_SESSION_RUNTIME_WRITES=262144,
    TXM_SESSION_FIRMWARE_WRITES=524288, TXM_SESSION_AP_CPU_FIRST=1048576,
    TXM_SESSION_AP_CPU_ROWS=2097152, TXM_SESSION_AP_PLATFORM=4194304,
    TXM_SESSION_AP_REVISION=8388608, TXM_SESSION_AP_CLOCK=16777216,
    TXM_SESSION_AP_TEMPLATE_CLOCK=33554432, TXM_SESSION_AP_TIMER=67108864,
    TXM_SESSION_AP_MATRIX=134217728, TXM_SESSION_AP_REGISTRATION=268435456,
    TXM_SESSION_AP_REQUEST=536870912
};

typedef struct {
    vm_monitor_prefix prefix;
    vm_monitor_publish_result publication;
    vm_monitor_kernel_config_result kernel;
    txm_monitor_run txm;
    txm_monitor_pending record;
    txm_model_layout layout;
    struct vm_monitor_tree_result tree;
    vm_monitor_boot_cpu_result cpu;
    struct vm_monitor_slot slots[10];
    unsigned char kernel_config[0x90],kernel_written[0x90];
    uint32_t attempted,failed;
    int32_t producer_status,tree_status,layout_status;
    txm_startup_path startup;
    txm_monitor_range_result range;
    vm_monitor_boot_origin_result origin;
    txm_monitor_command_result command;
    vm_monitor_slot_fields_row slot_fields[10];
    vm_monitor_slot_fields_result field_result;
    txm_global_image globals;
    txm_global_transfer transfer;
    vm_monitor_cpu_inventory_row declarations[10];
    vm_monitor_cpu_inventory_result inventory;
    txm_diagnostic_writes runtime_writes,firmware_writes;
    vm_monitor_cpu_first_result first_cpu;
    vm_monitor_cpu_rows_result cpu_rows;
    vm_monitor_pe_result platform;
    vm_monitor_revision_result revision;
    vm_monitor_identity_result runtime_identity,template_identity;
    vm_monitor_timer_result timer;
    vm_monitor_matrix_result matrix;
    vm_monitor_registration_result registration;
    vm_monitor_cpu_request_result request;
} txm_session_state;

/* 21G101 j717ap. The two entry offsets select an existing input ABI.
 * The producer runs once. XNU, TXM and the CPU and device tree readers
 * consume a shared private view. Child failures do not erase siblings.
 * Zero means the attempted fragments ran. See the component stops for
 * pending list, page service and clock/constructor boundaries. */
int txm_monitor_session(const vm_monitor_source *,uint32_t entry_offset,
                        const sptm_boot_allocate_state *,const txm_session_input *,
                        unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                        txm_session_state *);
/* Optional saved-counter ABI. The early current-CPU-only entry does not
 * have the saved stack frame needed for this continuation. */
int txm_monitor_return_session(const vm_monitor_source *,const sptm_boot_allocate_state *,
                               const txm_session_input *,unsigned char log[TXM_LOG_BYTES],
                               unsigned char *table,size_t room,txm_session_state *,
                               vm_monitor_return *);
int txm_monitor_compare_session(const vm_monitor_source *,uint32_t entry_offset,
                                const sptm_boot_allocate_state *,const txm_session_input *,
                                unsigned char log[TXM_LOG_BYTES],unsigned char *table,size_t room,
                                txm_session_state *,vm_monitor_return *optional_return,
                                const txm_firmware_sample *);
#endif
