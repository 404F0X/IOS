/* Readable target components: OSMetaClass.cpp safeMetaCast/checkMetaCast.
 * Bus callbacks preserve strict missing-input behavior. A NULL getMetaClass
 * result still causes the target's read at NULL+0x10 when it is not the type.
 * PAC uses the caller's existing explicit software LAB architecture callback.
 */
#include <stdint.h>
#define B UINT64_C(0xfffffe0000000000)
typedef int (*rd)(void *,uint64_t,uint64_t,uint64_t *);
typedef int (*wr)(void *,uint64_t,uint64_t,uint64_t);
typedef int (*pac)(void *,uint64_t,uint64_t,uint64_t,uint64_t *);
typedef struct { void *ctx; rd read; wr write; pac auth; } provider_bus;
static uint64_t blend(uint64_t address, uint64_t discriminator) {
    return (address & UINT64_C(0xffffffffffff)) | discriminator << 48;
}
int provider_vptr_suffix(provider_bus *b,uint64_t object) {
    uint64_t vptr;
    if (!b->auth(b->ctx,B+0x88b094c,B+0x7b3ed90,blend(object,0xcda1),&vptr)) return 0;
    return b->write(b->ctx,B+0x88b0950,object,vptr);
}
int provider_cast_call(provider_bus *b,uint64_t driver,uint64_t object,
                       uint64_t *result,uint64_t *next) {
    uint64_t reference,type,vptr,getter,meta;
    if (!b->read(b->ctx,B+0x8eb3148,B+0x7c26dc8,&reference) ||
        !b->read(b->ctx,B+0x8eb314c,reference,&type)) return 0;
    *result=object;
    if (object) {
        if (!b->read(b->ctx,B+0x857da30,object,&vptr) ||
            !b->auth(b->ctx,B+0x857da3c,vptr,blend(object,0xcda1),&vptr) ||
            !b->read(b->ctx,B+0x857da40,vptr+0x38,&getter) ||
            !b->auth(b->ctx,B+0x857da54,getter,blend(vptr+0x38,0xfffc),&getter)) return 0;
        if (getter != B+0x88b08ac) return 0; /* only this target leaf is bound */
        meta=B+0xac85c48; /* actual ADRP/ADD getter, no metaclass BSS read */
        while (meta != type) {
            if (!b->read(b->ctx,B+0x857da60,meta+0x10,&meta)) return 0;
            if (!meta) { *result=0; break; }
        }
    }
    if (!b->write(b->ctx,B+0x8eb3158,driver+0x1f0,*result)) return 0;
    *next=*result ? B+0x8eb1308 : B+0x8eb3580;
    return 1;
}
