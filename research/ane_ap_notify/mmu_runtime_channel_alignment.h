#ifndef ANE_MMU_RUNTIME_CHANNEL_ALIGNMENT_H
#define ANE_MMU_RUNTIME_CHANNEL_ALIGNMENT_H
#include "mmu_runtime_device_mapper.h"

typedef struct {
    mapper_word value,stop,missing,width,reads,writes;
    unsigned status,returned;
} channel_alignment_result;

/* Actual9595C getter,3B590 wrapper, or2B86C..2B878 publication fragment.
 * D9D7C is read as32 bits and zero extended;2B874 writes all64 bits508710.
 * For entry2B86C caller_return must be2B878: this is the real interior
 * boundary, not a return of the unfinished VM constructor. No object,
 * register, source bytes or initialized destination is synthesized here.
 * Memory callbacks use the current caller's Bus; failed writes commit none.
 * DAIF/CPU banks are untouched. C abstracts helper-private stack spills.
 */
int runtime_channel_alignment_reference(const mapper_bus *,mapper_word entry,
    mapper_word caller_return,channel_alignment_result *);
#endif
