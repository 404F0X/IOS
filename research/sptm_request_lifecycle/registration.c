/* Target21G101 8ed24 persistent semantics; callback failures stop immediately. */
#include <stdint.h>
#include <stddef.h>
typedef int (*read_fn)(void *, uint64_t, unsigned, uint64_t *);
typedef int (*write_fn)(void *, uint64_t, unsigned, uint64_t);
struct services { void *context; read_fn read; write_fn write; };
struct result { uint64_t cell, old, stripped; uint32_t diagnostic; };

int sptm_register(const struct services *s, uint64_t cpu, uint32_t index,
                  uint64_t pointer, uint64_t mask, struct result *out)
{
    const uint64_t b=UINT64_C(0xfffffff027000000);
    uint64_t row,flags,table,old; int err;
    *out=(struct result){0};
    if ((err=s->read(s->context,cpu+0x410,1,&row))) return err;
    if (index>15) {out->diagnostic=0x8edb8;return 0;}
    if ((err=s->read(s->context,b+0xa53f8,8,&flags))) return err;
    if (flags&(UINT64_C(1)<<17)) {out->diagnostic=0x8edb8;return 0;}
    if ((err=s->read(s->context,b+0x59af0,8,&table))) return err;
    table=(((uint32_t)(row-1))<2 ? table : b+0x594f0);
    out->cell=table+row*0x180+(uint64_t)index*24;
    if ((err=s->read(s->context,out->cell,8,&old))) return err;
    out->old=old;
    if (old) {out->diagnostic=0x8ee20;return 0;}
    out->stripped=(pointer&UINT64_C(0x0000ffffffffffff))|
        ((pointer&(UINT64_C(1)<<55))?UINT64_C(0xffff000000000000):0);
    if ((err=s->write(s->context,out->cell,8,out->stripped))) return err;
    return s->write(s->context,out->cell+8,8,mask);
}
