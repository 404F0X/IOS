#ifndef ANE_MMU_RUNTIME_TIMER_H
#define ANE_MMU_RUNTIME_TIMER_H
#include <stdint.h>

typedef uint64_t timer_word;
typedef int (*timer_read_fn)(void *,timer_word pc,timer_word address,
                             unsigned width,timer_word *value);
typedef int (*timer_write_fn)(void *,timer_word pc,timer_word address,
                              unsigned width,timer_word value);
enum timer_register { TIMER_CNTFRQ_EL0=1, TIMER_CNTPCT_EL0=2 };
typedef int (*timer_arch_fn)(void *,timer_word pc,unsigned reg,
                             timer_word *value);
enum timer_status {
    TIMER_RETURNED=0,TIMER_MISSING_READ=1,TIMER_MISSING_WRITE=2,
    TIMER_MISSING_ARCH=3,TIMER_EXTERNAL_CALL=4,TIMER_UNSUPPORTED=5,
    TIMER_INVALID_ARGUMENT=6
};
typedef struct {
    timer_word value,stop,missing,missing_size,daif;
    timer_word counter_reads,frequency_reads,external_arg0,external_arg1;
    unsigned status;
} timer_result;

/* Function ABI for target94630/99950 dispatch,94644 adjusted ticks,
 * 99a9c set-time,99b4c ticks->microseconds and99b70 microseconds->ticks.
 * The three96b84 pure-virtual slots stop before their actual panic call.
 * Memory and architectural reads have no defaults. Return1 from callbacks
 * on success,0 for an absent input; a failed write must commit nothing.
 * Only RAM/device writes are modeled, not this function ABI's private stack.
 * The inherited mapper and active IRQ-accounting callbacks stop as external
 * calls with exact PC/arguments. They are never given synthetic success.
 * On RETURNED, value is X0 and stop is caller_return. On a strict stop all
 * preceding writes and updated DAIF remain committed. No other GPR promise.
 * The same opaque memory context can be reused for an object's lifecycle. */
int runtime_timer_reference(timer_word entry,timer_word x0,timer_word x1,
                             timer_word x2,timer_word x3,
                             timer_word caller_return,timer_word daif,
                             timer_read_fn read,timer_write_fn write,
                             timer_arch_fn architecture,void *opaque,
                             timer_result *result);
#endif
