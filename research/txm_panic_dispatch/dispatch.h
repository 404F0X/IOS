#ifndef M4_PANIC_DISPATCH_H
#define M4_PANIC_DISPATCH_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t fp, lr, sp_el0, caller, message;
} SptmPanicRecord;
_Static_assert(offsetof(SptmPanicRecord, message)==0x20,"panic message offset");
_Static_assert(sizeof(SptmPanicRecord)==0x28,"panic record size");

typedef struct {
    void *context;
    int (*read)(void *, uint64_t pc, uint64_t address, unsigned width, uint64_t *);
    int (*write)(void *, uint64_t pc, uint64_t address, unsigned width, uint64_t);
    int (*arch)(void *, uint64_t pc, uint32_t word, uint64_t a, uint64_t b, uint64_t *);
} PanicServices;

typedef struct {
    uint64_t sp, fp, lr, message;
    uint64_t record, event, dispatch_pc, dispatch_lr;
} PanicDispatch;

int sptm_prepare_panic_dispatch(PanicServices *, PanicDispatch *);
#endif
