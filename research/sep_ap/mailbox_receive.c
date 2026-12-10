#include <stdint.h>
typedef uint64_t U;
typedef int(*Read)(void*,U,U,unsigned,U*);
typedef int(*Write)(void*,U,U,unsigned,U);
typedef int(*Auth)(void*,U,unsigned,U,U,U*);
typedef int(*Call)(void*,U,U,unsigned,const U*,U*);
typedef int(*ReadPair)(void*,U,U,U*,U*);
typedef struct{void*ctx;Read read;Write write;Auth auth;Call call;ReadPair read_pair;} Environment;
typedef struct{U x0,stop_pc;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,t,n,...) do{U av[8]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(t),(n),av,&returned))return 0;}while(0)
static U blend(U a,unsigned d){return(a&UINT64_C(0xffffffffffff))|((U)d<<48);}
static int virtual_call(Environment*e,Result*r,U object,U slot,unsigned diversity,
    U loadpc,U authpc,U slotpc,U callpc,unsigned argc,U arg1,U arg2,U*out)
{
    U raw,table,target,args[3]={object,arg1,arg2};
    r->stop_pc=loadpc;if(!e->read(e->ctx,loadpc,object,8,&raw))return 0;
    r->stop_pc=authpc;if(!e->auth(e->ctx,authpc,0,raw,blend(object,0xcda1),&table))return 0;
    slot+=table;r->stop_pc=slotpc;if(!e->read(e->ctx,slotpc,slot,8,&raw))return 0;
    r->stop_pc=callpc;if(!e->auth(e->ctx,callpc,1,raw,blend(slot,diversity),&target))return 0;
    return e->call(e->ctx,callpc,target,argc,args,out)?1:0;
}
#define VC(slot,div,lp,ap,sp,cp,n,a1,a2) do{int rc=virtual_call(e,r,object,0x##slot,0x##div,K(lp),K(ap),K(sp),K(cp),n,a1,a2,&returned);if(rc!=1)return rc;}while(0)

int sep_mb_ready(Environment*e,U object,Result*r)
{
    U v;U result=UINT64_C(0xe00002d7);
    LOAD(884ea28,object+0x121,1,v);if(v){r->x0=result-0x10;return 1;}
    LOAD(884ea38,object+0x108,1,v);if(!v){r->x0=result;return 1;}
    LOAD(884ea40,object+0x133,1,v);r->x0=v?result:0;return 1;
}

int sep_mb_read32(Environment*e,U object,U offset,Result*r)
{
    U mapping,v;LOAD(884b4f0,object+0x100,8,mapping);
    LOAD(884b4f4,mapping+(uint32_t)offset,4,v);r->x0=v;return 1;
}

int sep_mb_raw(Environment*e,U object,U output,Result*r)
{
    U mapping,lo,hi;LOAD(884abe0,object+0x100,8,mapping);
    r->stop_pc=K(884abec);
    if(!e->read_pair(e->ctx,K(884abec),mapping+0x8830,&lo,&hi))return 0;
    STORE(884abf0,output,8,lo);STORE(884abf0,output+8,8,hi);r->x0=object;return 1;
}

int sep_mb_lock(Environment*e,U object,Result*r)
{
    U lock,returned;LOAD(884b480,object+0xe0,8,lock);
    CALL(884b488,K(815ab30),1,0);
    U irq=(uint32_t)returned;CALL(884b494,K(8156844),1,lock);
    STORE(884b498,object+0xe8,4,irq);r->x0=returned;return 1;
}

/* Exact trace helper prefix, including its real NULL-buffer return. A live
 * buffer needs the actual compare-swap component; the following timer remains
 * an explicit continuation at +8851700. */
int sep_mb_trace(Environment*e,U trace,U message,U budget,Result*r)
{
    U buffer,words,old,v,n,size,returned;
    LOAD(8851964,trace+0x14,4,words);(void)words;(void)message;
    LOAD(88516b0,trace,8,buffer);
    if(!buffer){r->x0=trace;return 1;}
    for(;;){
        if(!budget--){r->stop_pc=K(88516d0);return -2;}
        LOAD(88516d0,trace+0x10,4,old);LOAD(88516d4,trace+0x10,4,v);
        LOAD(88516d8,trace+0x14,4,n);n=(uint32_t)(v+n+1);
        LOAD(88516e4,trace+8,4,size);U quotient=size?(uint32_t)n/(uint32_t)size:0;
        n=(uint32_t)(n-quotient*size);
        CALL(88516f8,K(857cf9c),3,old,n,trace+0x10);
        if((uint32_t)returned){r->stop_pc=K(8851700);return 2;}
    }
}

int sep_mb_error(Environment*e,U object,U control,U mask,U incoming_sp,Result*r)
{
    U returned;if(!((uint32_t)control&(uint32_t)mask)){r->x0=object;return 1;}
    U sp=incoming_sp-0x30;
    STORE(884f0c4,object+0x133,1,1);
    STORE(884f0dc,sp+0x10,8,K(710004c));STORE(884f0dc,sp+0x18,8,0x3b9);
    STORE(884f0e0,sp,8,K(710075c));STORE(884f0e0,sp+8,8,control);
    CALL(884f0ec,K(872d078),1,K(7100737));return -4;
}

static int after_raw(Environment*e,U object,U output,U count_pointer,U trace,U index,
                     U budget,U*more,U*next_output,U*next_index,Result*r)
{
    (void)object;
    U control,count;LOAD(884ab48,output+0xc,4,control);
    int rc=sep_mb_trace(e,trace,output,budget,r);if(rc!=1)return rc;
    STORE(884ab58,output+0xc,4,0);
    *more=0;*next_output=output;*next_index=index;
    if((control&0xf00000)==0x100000)return 1;
    LOAD(884ab68,count_pointer,4,count);
    *next_output=output+0x10;*next_index=(uint32_t)(index+1);*more=(uint32_t)index<(uint32_t)count;
    return 1;
}

/* Full ASC-v6 batch controller. Successful virtual service completion is
 * supplied only by the exact authenticated callee's composed implementation. */
int sep_mb_batch(Environment*e,U object,U output,U count_pointer,U incoming_sp,U budget,Result*r)
{
    U returned,control,count,result=UINT64_C(0xe00002d8),index=0;
    if(!output){CALL(884abd4,K(884b7a8),0,0);return -4;}
    if(!count_pointer){CALL(884abd8,K(884b7f4),0,0);return -4;}
    int rc=sep_mb_ready(e,object,r);if(rc!=1)return rc;
    if((uint32_t)r->x0){result=(uint32_t)r->x0;goto publish;}
    VC(600,603f,884aa80,884aa8c,884aa98,884aaac,1,0,0);
    VC(640,aaa7,884aab0,884aabc,884aac8,884aae0,2,0x8114,0);
    control=returned;
    rc=sep_mb_error(e,object,control,0xc0000,incoming_sp-0x40,r);if(rc!=1)return rc;
    if(!(control&0xf00000))goto unlock;
    LOAD(884ab00,count_pointer,4,count);if(!count)goto unlock;
    index=1;
    for(;;){
        if(!budget--){r->stop_pc=K(884ab14);return -2;}
        VC(630,a58e,884ab14,884ab20,884ab2c,884ab44,2,output,0);
        U more,next_output,next_index;
        rc=after_raw(e,object,output,count_pointer,object+0x90,index,budget,&more,&next_output,&next_index,r);
        if(rc!=1)return rc;
        if(!more)break;
        output=next_output;index=next_index;
    }
    result=0;
unlock:
    VC(608,17ae,884ab88,884ab94,884aba0,884abb4,1,0,0);
publish:
    STORE(884abb8,count_pointer,4,(uint32_t)index);r->x0=result;return 1;
}

int sep_mb_pop(Environment*e,U object,U output,U incoming_sp,Result*r)
{
    U returned,count;U count_pointer=incoming_sp-0x14;
    STORE(884a9dc,count_pointer,4,1);
    VC(5b8,a823,884a9e0,884a9ec,884a9f8,884aa0c,3,output,count_pointer);
    LOAD(884aa10,count_pointer,4,count);
    r->x0=((uint32_t)count!=1&&(uint32_t)returned!=UINT32_C(0xe00002c7))?UINT32_C(0xe00002d8):(uint32_t)returned;
    return 1;
}

/* New finite ABI: the real +630 leaf has already been selected/authenticated
 * by the external caller, and returns to +884ab48. No virtual pointer or lock
 * completion is manufactured. It deliberately stops at the next actual vptr. */
int sep_mb_raw_call_tail(Environment*e,U object,U output,U count_pointer,U trace,U index,U budget,Result*r)
{
    int rc=sep_mb_raw(e,object,output,r);if(rc!=1)return rc;
    U more,next_output,next_index,returned;
    rc=after_raw(e,object,output,count_pointer,trace,index,budget,&more,&next_output,&next_index,r);
    if(rc!=1)return rc;
    if(more){
        (void)next_index;
        VC(630,a58e,884ab14,884ab20,884ab2c,884ab44,2,next_output,0);
        r->stop_pc=K(884ab48);return 2;
    }
    VC(608,17ae,884ab88,884ab94,884aba0,884abb4,1,0,0);
    STORE(884abb8,count_pointer,4,(uint32_t)index);r->x0=0;return 1;
}
