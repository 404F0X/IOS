#ifndef SPTM_MAP_R32_H
#define SPTM_MAP_R32_H
#include <stdint.h>
/* Independent implementation environment, never appended guest registers.
 * Exact MRS encodings (instruction bits20:5) are passed to arch_read.
 * No implicit value exists for an absent encoding. Thread pointers returned
 * by arch_read refer to caller materialized guest memory accessed through read.
 * Writes to that memory remain persistent even when a later operation stops.
 */
typedef int (*r32_read)(void *,uint64_t,void *,unsigned);
typedef int (*r32_write)(void *,uint64_t,const void *,unsigned);
typedef int (*r32_arch_read)(void *,uint32_t,uint64_t *);
/* One event per sequential primitive, in program order. CAS event operands
 * contain address, expected, desired, and actual observation. This models a
 * controlled interleaving, not concurrent hardware execution. */
typedef struct {uint64_t pc,kind,encoding,address,expected,desired,observed;} r32_event;
typedef int (*r32_event_sink)(void *,const r32_event *);
/* atomic_observe may explicitly change guest memory before the CAS reads it.
 * A failure stops execution; a missing callback means no scripted mutation.
 * The actual read/compare/conditional write still determines CAS success.
 */
typedef int (*r32_atomic_observe)(void *,uint64_t,uint64_t,unsigned);
typedef struct {void *ctx;r32_read read;r32_write write;r32_arch_read arch_read;r32_event_sink event;r32_atomic_observe atomic_observe;} r32_environment;
/* All state is explicit. Bus callbacks are sequential, width strict, and own
 * guest stack bytes. The arch callback receives PC, original word, operands
 * a/b and result. Missing input returns false before that operation commits.
 * MRS returns the supplied architectural read; MSR SPSel returns the selected
 * bank SP; PAC/XPACI returns explicitly assumed transformed pointer; BRAA
 * returns explicitly resolved target. None establishes hardware authenticity.
 * error:0 reached81476f0 before first window instruction;1 bus;2 unknownPC;3 absent arch;
 * 4 trap;6 event sink;8 budget;9 unsupported condition;10 diagnostic boundary.
 */
typedef int (*r33_arch)(void *,uint64_t,uint32_t,uint64_t,uint64_t,uint64_t *);
typedef struct {uint64_t x[31],sp,pc,nzcv,error,detail;unsigned char q[32][16];} r33_state;
int reason3_run(r32_environment *,r33_arch,r33_state *);
#endif

