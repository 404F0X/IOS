/* Complete constructor ABI prefixes, preserving the first real absent read.
 * OSObject/base construction -> derived vptr -> instanceConstructed.
 * The separate static MetaClass lifecycle stops at the actual kalloc type view.
 */
#include <stdint.h>
#define B UINT64_C(0xfffffe0000000000)
typedef int (*rd)(void *,uint64_t,uint64_t,unsigned,uint64_t *);
typedef int (*wr)(void *,uint64_t,uint64_t,unsigned,uint64_t);
typedef int (*pac)(void *,uint64_t,uint64_t,uint64_t,uint64_t *);
typedef struct {void *ctx;rd read;wr write;pac auth;} construct_bus;
static uint64_t blend(uint64_t p) {return (p&UINT64_C(0xffffffffffff))|UINT64_C(0xcda1000000000000);}
static int vptr(construct_bus *b,uint64_t pc,uint64_t store_pc,uint64_t object,uint64_t table) {
    uint64_t signed_pointer;
    if (!b->auth(b->ctx,pc,table,blend(object),&signed_pointer))return 0;
    return b->write(b->ctx,store_pc,object,8,signed_pointer);
}
int construct_post_allocation(construct_bus *b,uint64_t object) {
    uint64_t count;
    if (!b->write(b->ctx,B+0x86194cc,object+8,4,1) ||
        !vptr(b,B+0x86194e4,B+0x86194e8,object,B+0x7ad4058) ||
        !vptr(b,B+0x88b09b8,B+0x88b09bc,object,B+0x7b3ed90))return 0;
    /* Target LDADD reads first. Unknown metaclass count stops before its write. */
    if (!b->read(b->ctx,B+0x857ee38,B+0xac85c6c,4,&count))return 0;
    return -1; /* this bounded component requires continuation before commit */
}
int construct_static_metaclass(construct_bus *b,uint64_t meta) {
    uint64_t super,flags;
    if (!b->read(b->ctx,B+0x88b08d4,B+0x7b3ad30,8,&super) ||
        !vptr(b,B+0x857d8a4,B+0x857d8a8,meta,B+0x7a90b00) ||
        !b->write(b->ctx,B+0x857d8ac,meta+0x20,4,0xd8) ||
        !b->write(b->ctx,B+0x857d8ac,meta+0x24,4,0) ||
        !b->write(b->ctx,B+0x857d8b8,meta+0x10,8,super))return 0;
    if (!b->read(b->ctx,B+0x857d8bc,B+0x7ae47c8,4,&flags))return 0;
    return -1; /* kalloc allocator inputs have not been produced */
}
