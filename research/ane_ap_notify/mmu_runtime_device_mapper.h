#ifndef ANE_RUNTIME_DEVICE_MAPPER_H
#define ANE_RUNTIME_DEVICE_MAPPER_H
#include <stddef.h>
#include <stdint.h>
typedef uint64_t mapper_word;
typedef int (*mapper_read_fn)(void *,mapper_word pc,mapper_word address,unsigned width,mapper_word *);
typedef int (*mapper_write_fn)(void *,mapper_word pc,mapper_word address,unsigned width,mapper_word);
/* Physical reads bypass VA translation, using this Bus's own descriptor bytes. */
typedef int (*mapper_action_fn)(void *,unsigned kind,mapper_word pc,mapper_word operand,mapper_word *result);
enum {MAPPER_DAIFSET=1,MAPPER_DAIFCLR=2,MAPPER_DSB=3,MAPPER_ISB=4,
      MAPPER_AT=5,MAPPER_VMALLE1IS=6,MAPPER_VAALE1IS=7,
      MAPPER_MRS=8,MAPPER_MSR=9};
/* MAPPER_MRS: operand is the target's raw MRS instruction, result is the
 * independently supplied architectural read. MAPPER_MSR: operand is the
 * actual source-register value; the callback binds the instruction through
 * its target PC. Issued writes are not implicit values for subsequent reads.
 * Both actions must fail when their declared architectural interface is
 * absent; this interface supplies no reset values or hardware behavior. */
typedef struct {void *opaque;mapper_read_fn read,physical;mapper_write_fn write;mapper_action_fn action;} mapper_bus;
typedef struct {
    mapper_word value,stop,address,width,reads,writes,allocated,reused,pages,tlbi,daif;
    unsigned status; /* 0=returned,1=missing read,2=missing write,3=missing action,
                       4=unsupported/native callee or regime */
} mapper_result;
/* 9CD18 ->9CD24, policy1/21B. Explicit same-Bus TTBR/DAIF are mandatory inputs.
 * No architectural/default bank is constructed. Actions must implement the
 * caller's declared architecture domain, including DSB completion. */
int runtime_device_map(const mapper_bus *,mapper_word pa,mapper_word length,
                       mapper_word ttbr,mapper_word daif,mapper_result *);
/* 96BA8 through96BE0 publication, stopping immediately before96BE4.
 * Only the real mapping/publication branch reaches this exact boundary. */
int runtime_device_map_object(const mapper_bus *,mapper_word receiver,
                              mapper_word ttbr,mapper_word daif,mapper_result *);
#endif
