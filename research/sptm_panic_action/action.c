/* Readable semantics of the complete 612c8 nonreturning action.
 * WFE is a required architecture service. A failed service retains its PC.
 * No host printing, return-to-dispatch or exception delivery is inferred.
 */
#include <stdint.h>
typedef struct {
    void *context;
    int (*cpu)(void *, uint64_t pc, uint64_t *);
    int (*read)(void *, uint64_t pc, uint64_t address, uint64_t *);
    int (*wfe)(void *, uint64_t pc);
} Services;
typedef struct { uint64_t x0, x8, x9, pc; } State;
#define B UINT64_C(0xfffffff027000000)
int sptm_panic_action(Services *s, State *f) {
    uint64_t value;
    int stop;
    if (f->pc == B+0x612c8) {
        if ((stop=s->cpu(s->context, f->pc, &value))) return stop;
        f->x8=value;
        f->pc=B+0x612cc;
    }
    if (f->pc == B+0x612cc) { f->x8+=0x410; f->pc=B+0x612d0; }
    if (f->pc == B+0x612d0) { f->x9=f->x8+0x520; f->pc=B+0x612d4; }
    if (f->pc == B+0x612d4) {
        if ((stop=s->read(s->context, f->pc, f->x9+0x20, &value))) return stop;
        f->x0=value;
        f->pc=B+0x612d8;
    }
    for (;;) {
        if (f->pc == B+0x612d8) {
            if ((stop=s->wfe(s->context, f->pc))) return stop;
            f->pc=B+0x612dc;
        }
        if (f->pc != B+0x612dc) return 94;
        f->pc=B+0x612d8;
    }
}
