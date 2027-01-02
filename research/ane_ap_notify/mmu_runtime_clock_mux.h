#ifndef ANE_MMU_RUNTIME_CLOCK_MUX_H
#define ANE_MMU_RUNTIME_CLOCK_MUX_H
#include "mmu_runtime_arch_timer.h"

/* 99b98 multiplexes an optional reference clock (+20), event timer (+28),
 * fallback clock (+38), and fallback event timer (+40). All timestamps are
 * obtained by executing methods, never by returning recorded observations. */
typedef struct {
    timer_word value,stop,missing,width,daif,reads,writes,calls;
    arch_timer_call call;
    arch_timer_callee_result callee;
    unsigned status,returned;
} clock_mux_result;

/* Status uses arch_timer_status. Only nonstack memory is modeled. The actual
 * SP is required for command4's callee-owned output at SP-0x38. Unknown
 * methods stop at their exact entry; invoke must execute a real implementation
 * and may not acknowledge/replay a saved return or its writes. Known basic
 * timer methods execute runtime_timer_reference on this same memory context.
 * Input registers are the 31-GPR function entry bank, not a running thread's
 * saved context. An absent hardware observation remains a strict stop. */
int runtime_clock_mux_reference(const timer_word registers[31],timer_word sp,
                                 timer_word daif,timer_read_fn read,
                                 timer_write_fn write,timer_arch_fn architecture,
                                 arch_timer_invoke_fn invoke,void *opaque,
                                 clock_mux_result *result);
/* Actual9ccb0 deadline query: lock50aac8, earliest queue headDA248,
 * original clock conversion, caller output write and conditional unlock.
 * Same strict services and result semantics as the dispatcher. */
int runtime_clock_deadline_reference(timer_word output,timer_word caller_return,
                                      timer_word daif,timer_read_fn read,
                                      timer_write_fn write,timer_arch_fn architecture,
                                      arch_timer_invoke_fn invoke,void *opaque,
                                      clock_mux_result *result);
#endif
