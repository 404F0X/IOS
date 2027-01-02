#include "sptm_entry_mmu.h"
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus *b;U load;sptm_entry_mmu_result *r;} ctx;
static U pc(ctx *h,U off) {return h->load+off-0x4000;}
static void reg(ctx *h,unsigned n,U v) {h->r->x[n]=v;h->r->defined_mask|=UINT64_C(1)<<n;}
static U cmp(U a,U b) {
    U d=a-b;
    return ((d>>63)<<31)|((U)(d==0)<<30)|((U)(a>=b)<<29)|(((a^b)&(a^d))>>63<<28);
}
static int act(ctx *h,unsigned kind,U off,U word,U operand,U *out) {
    U value=0;h->r->pc=pc(h,off);
    if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,h->r->pc,operand,&value)) {
        h->r->status=3;h->r->stop=h->r->pc;h->r->missing=word;
        h->r->failed_kind=kind;h->r->failed_operand=operand;return 0;
    }
    h->r->actions++;if(out)*out=value;h->r->pc+=4;return 1;
}
int vm_sptm_entry_mmu_reference(const mapper_bus *bus,U load,
    const sptm_entry_mmu_input *in,sptm_entry_mmu_result *r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));ctx h={bus,load,r};r->pc=pc(&h,0x6b748);
    if(!in) {r->status=4;r->stop=r->pc;return 4;}
    memcpy(r->x,in->x,sizeof(r->x));r->defined_mask=in->defined_mask;r->sp=in->sp;r->nzcv=in->nzcv;
    U v;
    if(!act(&h,13,0x6b748,0xd5181000,r->x[0],NULL))return r->status;
    if(!act(&h,11,0x6b74c,0xd5033fdf,0xd5033fdf,NULL))return r->status;
    reg(&h,1,UINT64_C(0x10001000fc14713d));r->nzcv=cmp(r->x[0],r->x[1]);
    if(!(r->nzcv&(UINT64_C(1)<<30))) {r->pc=r->stop=pc(&h,0x6b764);r->waiting=1;return 0;}
    if(!act(&h,12,0x6b768,0xd5384240,0xd5384240,&v))return r->status;
    reg(&h,0,v);r->nzcv=cmp(v,8);
    if(v==8) {
        if(!act(&h,13,0x6b774,0xd51cd05f,0,NULL))return r->status;
        if(!act(&h,13,0x6b778,0xd51df13f,0,NULL))return r->status;
    }
    if(!act(&h,12,0x6b77c,0xd530024c,0xd530024c,&v))return r->status;
    reg(&h,12,v|UINT64_C(0x1000));
    if(!act(&h,13,0x6b784,0xd510024c,r->x[12],NULL))return r->status;
    if(!act(&h,12,0x6b788,0xd53cfc0c,0xd53cfc0c,&v))return r->status;
    reg(&h,12,v|UINT64_C(0x18));
    if(!act(&h,13,0x6b790,0xd51cfc0c,r->x[12],NULL))return r->status;
    if(!act(&h,12,0x6b794,0xd538000c,0xd538000c,&v))return r->status;
    reg(&h,12,v);reg(&h,30,r->x[30]+r->x[22]-r->x[23]);
    reg(&h,0,r->x[21]+r->x[22]-r->x[23]);
    r->pc=r->stop=r->x[30];r->reached_main=(r->pc==pc(&h,0x73638)+r->x[22]-r->x[23]);
    return 0;
}
