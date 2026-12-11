#ifndef ANE_MMU_RUNTIME_THREAD_H
#define ANE_MMU_RUNTIME_THREAD_H
#include <stdint.h>
#include "mmu_runtime_device_mapper.h"
typedef uint64_t thread_word;
typedef thread_word (*thread_read_fn)(thread_word address,unsigned width);
typedef void (*thread_write_fn)(thread_word address,thread_word low,
                                thread_word high,unsigned width);
typedef int (*thread_backed_fn)(thread_word address,unsigned width);
typedef struct {
    thread_word thread,context,request_thread,request_context;
    thread_word current,tpidrro,stop,missing,missing_size;
} thread_result;
typedef struct {
    thread_result state;
    thread_word value,daif;
    unsigned status,returned;
} thread_factory_result;
typedef struct {
    thread_word value,stop,missing,width,daif,thread,target;
    unsigned status,returned;
} thread_control_result;

enum { THREAD_REFERENCE_NEEDS_CNTPCT=103,THREAD_REFERENCE_NEEDS_ARCHITECTURE=104 };
enum { THREAD_DC_ZVA=10 };
typedef struct {
    thread_word value,stop,missing,width,daif,old_table,new_table,old_capacity,new_capacity;
    unsigned status,returned;
} thread_reserve_result;
typedef struct {
    thread_word value,stop,missing,width,daif,thread,accounting,timestamp,counter_reads;
    unsigned status,returned;
} thread_accounting_result;

/* Start at the actual 7c14 caller Frame, stop before the first native SVC or
 * strict boundary. The 7c14..7c30 producer supplies the fixed factory inputs;
 * initial GPRs/SP are retained in the API for the caller's captured Frame,
 * while this independent reference predicts non-stack RAM only. CPU/stack
 * and live architectural bank updates belong to the original-word checker.
 *
 * CurrentEL must be encoded 4 (EL1), SPSel 0 (EL1t), DAIF in bits [9:6].
 * Missing architectural inputs must be rejected by the caller before this
 * API: no reset/default values are selected here. Read sees initial RAM plus
 * prior write callbacks. Backed checks each complete access before read/write.
 *
 * Return 0: stopped before actual SVC at 9b764; 100: missing RAM; 103: actual
 * CNTPCT_EL0 MRS at 94644 (missing/size zero, no fabricated counter). Other
 * nonzero values retain the precise unsupported/assertion instruction in
 * result.stop. Earlier writes remain committed in the callback's RAM.
 *
 * ABI/layout is unchanged for the existing root checker. This is not a
 * mid-function continuation API: resume architectural/stack execution with
 * the preserved original target Frame, rather than replaying this entry. */
int runtime_thread_reference(const thread_word registers[31],thread_word sp,
                             thread_word currentel,thread_word spsel,
                             thread_word daif,thread_read_fn read,
                             thread_write_fn write,thread_backed_fn backed,
                             thread_result *result);

/* Actual9B200 wrapper's defined X0..5: name,entry,argument,stack,stack_size,
 * priority. It produces W6/X7 and option count zero before9B224. A nonzero
 * size follows the separate owned/caller stack constructor; size0 adopts
 * the live boot stack only when this Bus's current sentinel is4. A newly
 * allocated stack/context is constructor output, never a running snapshot.
 * Return/strict semantics and mandatory architecture profile match above.
 * The factory can genuinely return before the current-stack adoption and
 * first SVC; result.returned records that exact caller_return boundary. */
int runtime_thread_factory_reference(const thread_word arguments[6],
    thread_word caller_return,thread_word currentel,thread_word spsel,
    thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,thread_factory_result *result);

/* Same algorithm, with architecture callbacks at the actual C execution
 * points. MAPPER_MRS binds the original instruction in operand; DAIFSET/CLR
 * use their immediate; TPIDRRO MSR supplies the actual computed context.
 * The caller's current Bus architecture must execute the operation or
 * return0 atomically. Missing action stops104 at its real target PC.
 * This never accepts a precomputed event list. */
int runtime_thread_factory_with_architecture(const thread_word arguments[6],
    thread_word caller_return,thread_word currentel,thread_word spsel,
    thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,mapper_action_fn action,void *architecture_opaque,
    thread_factory_result *result);

/* Actual9BC20 command9: resolve this Bus's registry entry, compare/update
 * record+2B under the real scheduler lock, and return. Other commands stop
 * at their actual table-selected branch; a nonzero current-thread callback
 * stops before BLR9BDE8, with its target exposed. No callback succeeds by
 * default. Architecture action is mandatory and executes the same live
 * DAIF read/set/restore points as the factory's scheduler locks. */
int runtime_thread_control_reference(thread_word receiver,thread_word command,
    thread_word argument,thread_word caller_return,thread_word daif,
    thread_read_fn read,thread_write_fn write,thread_backed_fn backed,
    mapper_action_fn action,void *architecture_opaque,thread_control_result *);

/* Actual9C350 ->existing9B170 growth, real malloc/copy/zero/publication/free.
 * Count is W0 (not a synthesized capacity). The full current table and heap
 * come from read/write. THREAD_DC_ZVA action10 executes the existing Bus's
 * declared cache-zero operation at93588; it must preflight its complete
 * block and preserve the original byte writes/order. No zero backing is
 * inserted by this C API. Other architecture actions use the standard ABI. */
int runtime_thread_registry_reserve(thread_word count,thread_word caller_return,
    thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,mapper_action_fn action,void *architecture_opaque,
    thread_reserve_result *);

/* Resume the actual94644 Frame whose LR is A4CF0, inside A4BA8(event1).
 * registers/SP are that same Bus's live saved Frame. The still-live stack
 * supplies FIQ/IRQ restore flags and the factory's callee-saved state.
 * Execute the real timer algorithm, event2/4 accounting, publication and
 * factory scheduler-lock release. A following counter read consumes a new
 * action8 observation or stops103; no first sample/clock result is reused.
 * This finite path requires event1 and inactive accounting as proved by the
 * supplied saved Frame; other paths stop at their actual unmodeled callee.
 * No GPR/private-stack emulation or SVC return is promised by this C ABI. */
int runtime_thread_accounting_resume94644(const thread_word registers[31],
    thread_word sp,thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,mapper_action_fn action,void *architecture_opaque,
    thread_accounting_result *);
/* Continue the next saved94644 Frame, LR94700, inside scheduler-lock IRQ
 * restore. Execute timer/accounting end, restore IRQs and return through
 * the real live stack to9B5E0. The reached9B6C0 request reads live DAIF and
 * disables IRQs through the actual accounting-start algorithm; each new
 * counter read requires its own action8 input. Same finite function scope
 * and strict result ABI as the preceding accounting continuation. */
int runtime_thread_irq_accounting_resume94644(const thread_word registers[31],
    thread_word sp,thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,mapper_action_fn action,void *architecture_opaque,
    thread_accounting_result *);
/* Saved94644 LR946A8: finish the reached IRQ-accounting start using its
 * one actual timer observation, restore the real94660 stack to9B6E0, and
 * execute the shared scheduler request to9B764 (before SVC). registers[23]
 * is the incoming request DAIF produced by9B6D8 in the preceding stage.
 * CurrentEL/SPSel are read at94754/94760 through the current action bank.
 * Status0/returned0 at9B764 denotes the genuine pending instruction, not
 * an exception, a wait return, or a constructed live context. */
int runtime_thread_request_resume94644(const thread_word registers[31],
    thread_word sp,thread_word daif,thread_read_fn read,thread_write_fn write,
    thread_backed_fn backed,mapper_action_fn action,void *architecture_opaque,
    thread_accounting_result *);
#endif
