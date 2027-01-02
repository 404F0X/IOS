/* 21G93 APFS ordinary inode record callback and compact-record decoder. */
#include "apfs_inode_record.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_hash_lookup_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status; h->out->stop=pc;
    h->out->missing=address; h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) { stop(h,4,pc,pc,0); }
static U rd(Host *h,U pc,U address,unsigned width) {
    U v=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&v))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?v:v&((UINT64_C(1)<<(width*8))-1);
}
static void wr(Host *h,U pc,U address,unsigned width,U v) {
    if(width<8)v&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,v))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static void pair(Host *h,U pc,U address,U a,U b) {
    wr(h,pc,address,8,a); wr(h,pc,address+8,8,b);
}
static void dispatch(Host *h,U pc,U table,U index,U base,U expected) {
    int32_t delta=(int32_t)rd(h,pc,table+4*index,4);
    U target=base+(U)(int64_t)delta;
    if(target!=expected)boundary(h,target);
}
static void pending(Host *h,U pc,U target,U ret,U a0,U a1,U a2,U mask) {
    h->out->pending=(service_table_call){.pc=pc,.target=target,
        .arguments={a0,a1,a2},.defined_argument_mask=mask,.return_pc=ret};
    boundary(h,target);
}

static void callback_return(Host *h,U sp,U code) {
    (void)rd(h,K(a7a0cfc),sp+0x10,8);
    U ret=rd(h,K(a7a0cfc),sp+0x18,8);
    (void)rd(h,K(a7a0d00),sp,8);
    (void)rd(h,K(a7a0d00),sp+8,8);
    h->out->value=code; h->out->stop=ret; h->out->returned=1;
}
static void callback_after(Host *h,U ctx,U inode,U sp) {
    wr(h,K(a7a0cc4),ctx+8,8,inode);
    if(!inode)wr(h,K(a7a0cd8),ctx+0x18,4,12);
    callback_return(h,sp,inode?0:12);
}

static void decoder_return(Host *h,U sp,U inode) {
    (void)rd(h,K(a79f584),sp+0x80,8);
    U ret=rd(h,K(a79f584),sp+0x88,8);
    (void)rd(h,K(a79f588),sp+0x70,8);
    U saved19=rd(h,K(a79f588),sp+0x78,8);
    for(unsigned i=0;i<4;i++) {
        U address=sp+0x60-16*i;
        (void)rd(h,K(a79f58c)+4*i,address,8);
        (void)rd(h,K(a79f58c)+4*i,address+8,8);
    }
    if(ret==K(a7a0cc4))callback_after(h,saved19,inode,sp+0x90);
    else { h->out->value=inode; h->out->stop=ret; h->out->returned=1; }
}

/* A7A0340's type-3 validator. Its temporary frame is architectural state. */
static unsigned invalid_inode(Host *h,U key,U key_size,U value,U value_size,U sp) {
    pair(h,K(a7a0348),sp-0x10,sp+0x80,K(a79f578));
    unsigned invalid=1;
    if(key) {
        U tag=rd(h,K(a7a0354),key,8)>>60;
        dispatch(h,K(a7a036c),K(a7a05f4),tag,K(a7a0370),K(a7a03c4));
        invalid=key_size<8 || (value && value_size<0x5c);
    }
    (void)rd(h,K(a7a05e8),sp-0x10,8);
    (void)rd(h,K(a7a05e8),sp-8,8);
    return invalid;
}

static void decoded_inode(Host *h,const U x[31],U sp) {
    U inode=x[0],key=x[23],value=x[20];
    if(!inode) {
        U failures=rd(h,K(a79fbd4),K(ae14d50),4);
        wr(h,K(a79fbd4),K(ae14d50),4,failures+1);
        wr(h,K(a79ffc4),K(ae14d58),8,0x1a8);
        decoder_return(h,sp,0);
        return;
    }
    wr(h,K(a79f884),inode+0x1a0,8,0);
    /* STP Q0,Q0, high addresses first, then the separately issued base pair. */
    for(unsigned i=0;i<12;i++) {
        U address=inode+0x180-0x20*i,pc=K(a79f88c)+4*i;
        pair(h,pc,address,0,0); pair(h,pc,address+16,0,0);
    }
    pair(h,K(a79f8c8),inode,0,0); pair(h,K(a79f8c8),inode+16,0,0);
    U charged=rd(h,K(a79fc3c),K(ae14de0),8);
    wr(h,K(a79fc3c),K(ae14de0),8,charged+0x1a8);
    U packed=rd(h,K(a79fc40),key,8),tag=packed>>60;
    wr(h,K(a79fc48),inode+8,8,packed&UINT64_C(0x0fffffffffffffff));
    wr(h,K(a79fc50),inode,1,tag);
    wr(h,K(a79fc58),inode+1,1,1);
    wr(h,K(a79fc5c),inode+2,2,x[26]);
    if(tag<1 || tag>14) { decoder_return(h,sp,inode); return; }
    dispatch(h,K(a79fc7c),K(a7a0308),tag-1,K(a79fc80),K(a79fce8));
    for(unsigned i=0;i<6;i++) {
        U pc=K(a79fcec)+8*i;
        wr(h,pc+4,inode+0x38+8*i,8,rd(h,pc,value+8*i,8));
    }
    wr(h,K(a79fd20),inode+0x70,4,rd(h,K(a79fd1c),value+0x38,4));
    wr(h,K(a79fd28),inode+0x68,8,rd(h,K(a79fd24),value+0x30,8));
    for(unsigned i=0;i<5;i++) {
        U pc=K(a79fd2c)+8*i;
        wr(h,pc+4,inode+0x74+4*i,4,rd(h,pc,value+0x3c+4*i,4));
    }
    wr(h,K(a79fd58),inode+0x88,2,rd(h,K(a79fd54),value+0x50,2));
    wr(h,K(a79fd60),inode+0x8a,2,rd(h,K(a79fd5c),value+0x52,2));
    wr(h,K(a79fd68),inode+0x90,8,rd(h,K(a79fd64),value+0x54,8));
    if(x[21]>=0x5d)
        pending(h,K(a79fd80),K(a816480),K(a79fd84),inode+0x148,value+0x5c,x[21]-0x5c,7);
    decoder_return(h,sp,inode);
}

static void decoder(Host *h,const U x[31],U caller_sp) {
    U sp=caller_sp-0x90;
    for(unsigned i=0;i<5;i++)
        pair(h,K(a79f544)+4*i,sp+0x30+16*i,x[28-2*i],x[27-2*i]);
    pair(h,K(a79f558),sp+0x80,x[29],x[30]);
    if(invalid_inode(h,x[1],x[2],x[3],x[4],sp)) {
        decoder_return(h,sp,0); return;
    }
    U tag=rd(h,K(a79f5a4),x[1],8)>>60;
    if(tag<1 || tag>14)boundary(h,K(a79f5e8));
    dispatch(h,K(a79f5cc),K(a7a0284),tag-1,K(a79f5d0),K(a79f61c));
    dispatch(h,K(a79f7c4),K(a7a02bc),tag-1,K(a79f7c8),K(a79f86c));
    U zone=rd(h,K(a79f874),K(ae14d20),8);
    pending(h,K(a79f878),K(808de20),K(a79f87c),zone,0,0,1);
}

static void callback(Host *h,const U x[31],U caller_sp) {
    U sp=caller_sp-0x20,ctx=x[4];
    pair(h,K(a7a0c7c),sp,x[20],x[19]);
    pair(h,K(a7a0c80),sp+0x10,x[29],x[30]);
    U packed=rd(h,K(a7a0c8c),x[0],8);
    U wanted=rd(h,K(a7a0c94),ctx+0x10,8);
    if((packed&UINT64_C(0x0fffffffffffffff))!=wanted) {
        wr(h,K(a7a0cd8),ctx+0x18,4,2);
        callback_return(h,sp,2); return;
    }
    U tag=packed>>60;
    if(tag!=3) {
        U inode=rd(h,K(a7a0ce0),ctx+8,8);
        if(inode && tag==4)wr(h,K(a7a0cf4),ctx+0x1c,4,1);
        callback_return(h,sp,2); return;
    }
    U child[31]; memcpy(child,x,sizeof(child));
    child[0]=rd(h,K(a7a0cbc),ctx,8);
    child[1]=x[0]; child[2]=x[1]; child[3]=x[2]; child[4]=x[3];
    child[19]=ctx; child[29]=sp+0x10; child[30]=K(a7a0cc4);
    decoder(h,child,sp);
}

int apfs_inode_record_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,apfs_hash_lookup_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a7a0c78))callback(&h,x,sp);
    else if(entry==K(a79f53c))decoder(&h,x,sp);
    else if(entry==K(a79f87c))decoded_inode(&h,x,sp);
    else if(entry==K(a7a0cc4))callback_after(&h,x[19],x[0],sp);
    else boundary(&h,entry);
    return 0;
}
