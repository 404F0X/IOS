#ifndef TXM_MONITOR_COMMAND_H
#define TXM_MONITOR_COMMAND_H
#include "command.h"
#include "monitor_start.h"

enum txm_monitor_command_stage {
    TXM_COMMAND_REGIONS=1, TXM_COMMAND_PUBLISH, TXM_COMMAND_LENGTH, TXM_COMMAND_DONE
};
typedef struct {
    txm_command_result publication,length;
    uint64_t image,pointer,reads,bytes,missing,width;
    uint32_t stage,memory_status;
    int32_t component_status;
} txm_monitor_command_result;

/* Separate ordinary diagnostic ABI over an already-composed TXM run and
 * that invocation's physical publication. The +58 input comes from run;
 * the original image slot is read once, then publication writes affect a
 * private eight-byte slot only. All other accesses use the region table.
 * Only lengths, addresses, counts and stops leave this reader. In particular
 * an unreadable vector is never padded or scanned beyond the failed access.
 * The original independent command_check supplies the instruction evidence;
 * this adapter does not claim this diagnostic ran in the cold entry path. */
int txm_monitor_command(const txm_monitor_options *,const txm_monitor_run *,
                        vm_monitor_read,void *,txm_monitor_command_result *);
/* Length only. The slot already exists in the cold global recipient. */
int txm_monitor_command_resume(const txm_monitor_options *,const txm_monitor_run *,
                               const txm_log_state *,vm_monitor_read,void *,
                               txm_monitor_command_result *);
#endif
