#ifndef ANE_MMU_RUNTIME_TIMER_ACCOUNTING_H
#define ANE_MMU_RUNTIME_TIMER_ACCOUNTING_H
#include <stdint.h>

typedef uint64_t timer_accounting_word;
/* Services are supplied by the timer model's strict memory/architecture
 * engine. An absent read/write and an external call must leave that engine
 * at the indicated PC (for example by longjmp); they must not return a
 * fabricated value/success. These algorithms perform no allocation/locking.
 * Concurrent/reentrant modification of the accounting object is outside the
 * serialized single-PE function ABI. Duplicate source loads are preserved. */
typedef struct {
    void *opaque;
    timer_accounting_word (*read)(void *,timer_accounting_word pc,
                                  timer_accounting_word address,unsigned width);
    void (*write)(void *,timer_accounting_word pc,timer_accounting_word address,
                   unsigned width,timer_accounting_word value);
    timer_accounting_word (*ticks)(void *,timer_accounting_word vptr_pc,
                                   timer_accounting_word slot_pc,
                                   timer_accounting_word call_pc);
    unsigned (*disable_irq)(void *);
    void (*external)(void *,timer_accounting_word pc,timer_accounting_word target,
                      timer_accounting_word arg0,timer_accounting_word arg1);
} timer_accounting_services;

/* Exact a52d0..a52e8: X8 is object, X0 is the adjusted timestamp. */
void timer_accounting_start(const timer_accounting_services *services,
                             timer_accounting_word object,
                             timer_accounting_word timestamp);
/* Exact a57ec..a580c and a4b74..a4ba4. Reloads the live50ab18 pointer;
 * returns from the wrapper with accounting updated, before its caller's
 * separate a4a98(mode0) invocation. */
void timer_accounting_end(const timer_accounting_services *services,
                           timer_accounting_word timestamp);
/* Exact a4a98 control prefix. Unchanged/disabled/suppressed trace returns;
 * an event stops at the first actual a4b40->a4880 trace-service call. */
void timer_accounting_phase(const timer_accounting_services *services,
                             uint32_t phase,uint32_t require_started);
#endif
