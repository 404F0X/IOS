/* Structured original control/data flow; architecture effects use the same
 * Bus and explicit community/native architecture provider. */
#include "sptm_entry_pauth.h"
#include <string.h>

typedef mapper_word U;
typedef struct {const mapper_bus *b;U load;sptm_entry_pauth_result *r;} ctx;
static U pc(ctx *h,U off) {return h->load+off-0x4000;}
static void reg(ctx *h,unsigned n,U value) {h->r->x[n]=value;h->r->defined_mask|=UINT64_C(1)<<n;}
static int act(ctx *h,unsigned kind,U off,U word,U operand,U *out) {
    U value=0;h->r->pc=pc(h,off);
    if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,h->r->pc,operand,&value)) {
        h->r->status=3;h->r->stop=h->r->pc;h->r->missing=word;
        h->r->failed_kind=kind;h->r->failed_operand=operand;return 0;
    }
    h->r->actions++;if(out)*out=value;h->r->pc+=4;return 1;
}
static int read8(ctx *h,U off,U address,U *out) {
    h->r->pc=pc(h,off);
    if(!h->b||!h->b->read||!h->b->read(h->b->opaque,h->r->pc,address,8,out)) {
        h->r->status=1;h->r->stop=h->r->pc;h->r->missing=address;h->r->width=8;return 0;
    }
    h->r->reads++;h->r->pc+=4;return 1;
}
static int write8(ctx *h,U off,U address,U value) {
    h->r->pc=pc(h,off);
    if(!h->b||!h->b->write||!h->b->write(h->b->opaque,h->r->pc,address,8,value)) {
        h->r->status=2;h->r->stop=h->r->pc;h->r->missing=address;h->r->width=8;return 0;
    }
    h->r->writes++;h->r->pc+=4;return 1;
}
static int msr(ctx *h,U off,U word) {return act(h,13,off,word,h->r->x[0],NULL);}

int vm_sptm_entry_pauth_reference(const mapper_bus *bus,U load,
    const sptm_entry_pauth_input *in,sptm_entry_pauth_result *r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));ctx h={bus,load,r};r->pc=pc(&h,0x6b610);
    if(!in) {r->status=4;r->stop=r->pc;return 4;}
    memcpy(r->x,in->x,sizeof(r->x));r->defined_mask=in->defined_mask;r->sp=in->sp;r->nzcv=in->nzcv;
    U value;
    if(!act(&h,12,0x6b610,UINT64_C(0xd53efc80),UINT64_C(0xd53efc80),&value))return r->status;
    reg(&h,0,value);reg(&h,1,value&1);
    if(!r->x[1]) {r->pc=r->stop=pc(&h,0x6b610);r->waiting=1;return 0;}
    if(!act(&h,12,0x6b61c,UINT64_C(0xd53cf080),UINT64_C(0xd53cf080),&value))return r->status;
    reg(&h,0,(value|UINT64_C(0x11))&~UINT64_C(6));
    if(!msr(&h,0x6b630,UINT64_C(0xd51cf080)))return r->status;
    reg(&h,0,2);
    if(!msr(&h,0x6b638,UINT64_C(0xd51cff80)))return r->status;
    if(!act(&h,11,0x6b63c,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),NULL))return r->status;
    if(!read8(&h,0x6b640,pc(&h,0x6b8e8),&value))return r->status;
    reg(&h,0,value);
    static const U offsets[]={0x6b644,0x6b64c,0x6b654,0x6b65c,0x6b664,0x6b66c,
        0x6b674,0x6b67c,0x6b684,0x6b68c,0x6b694,0x6b69c};
    static const U words[]={0xd5182140,0xd5182160,0xd5182240,0xd5182260,0xd51cf100,0xd51cf120,
        0xd5182100,0xd5182120,0xd5182200,0xd5182220,0xd5182300,0xd5182320};
    for(unsigned i=0;i<12;i++) {
        if(i)reg(&h,0,r->x[0]+1);
        if(!msr(&h,offsets[i],words[i]))return r->status;
    }
    if(!act(&h,12,0x6b6a0,UINT64_C(0xd53800a1),UINT64_C(0xd53800a1),&value))return r->status;
    reg(&h,1,value&UINT64_C(0xffff));reg(&h,0,r->x[0]+r->x[1]+1);
    static const U extra_words[]={0xd51cfa00,0xd51cfa20,0xd51cfa40,0xd51cfa60};
    for(unsigned i=0;i<4;i++) {
        if(i)reg(&h,0,r->x[0]+1);
        if(!msr(&h,0x6b6b0+i*8,extra_words[i]))return r->status;
    }
    if(!r->x[24]) {
        reg(&h,19,r->x[30]);r->pc=r->stop=pc(&h,0x6b6d4);r->status=4;
        r->pending.pc=r->pc;r->pending.target=pc(&h,0x6b7ac);r->pending.return_pc=pc(&h,0x6b6d8);
        r->pending.defined_argument_mask=r->defined_mask&0xff;
        for(unsigned i=0;i<8;i++)r->pending.arguments[i]=r->x[i];
        return 4;
    }
    U metadata=(pc(&h,0x6b6ec)&~UINT64_C(0xfff))-UINT64_C(0x1000);
    reg(&h,12,metadata+0x28);
    if(!read8(&h,0x6b6f4,r->x[12],&value))return r->status;
    reg(&h,13,value);
    if(!value) {
        reg(&h,13,1);
        if(!write8(&h,0x6b700,r->x[12],r->x[13]))return r->status;
        reg(&h,12,metadata+0x10);
        if(!read8(&h,0x6b70c,r->x[12],&value))return r->status;
        reg(&h,13,value+r->x[22]-r->x[23]);
        if(!write8(&h,0x6b718,r->x[12],r->x[13]))return r->status;
        reg(&h,12,metadata+0x20);
        if(!read8(&h,0x6b724,r->x[12],&value))return r->status;
        reg(&h,13,value);
        if(value) {
            reg(&h,13,value+r->x[22]-r->x[23]);
            if(!write8(&h,0x6b734,r->x[12],r->x[13]))return r->status;
        }
    }
    reg(&h,0,UINT64_C(0x10001000fc14713d));
    r->pc=r->stop=pc(&h,0x6b748);r->reached_mmu=1;return 0;
}
