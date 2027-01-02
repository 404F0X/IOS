#include <stdint.h>
typedef uint64_t U;
typedef int(*Read)(void*,U,U,unsigned,U*);
typedef int(*Write)(void*,U,U,unsigned,U);
typedef int(*Auth)(void*,U,unsigned,U,U,U*);
typedef int(*Call)(void*,U,U,unsigned,const U*,U*);
typedef struct{void*ctx;Read read;Write write;Auth auth;Call call;} Environment;
typedef struct{U x0,stop_pc;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,t,n,...) do{U av[8]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(t),(n),av,&returned))return 0;}while(0)
static U blend(U a,unsigned d){return(a&UINT64_C(0xffffffffffff))|((U)d<<48);}
static U strip(U a){return(U)((int64_t)(a<<16)>>16);}
static int vcall(Environment*e,Result*r,U object,U slot,unsigned diversity,
                 U loadpc,U authpc,U slotpc,U callpc,U checkpc,unsigned argc,U arg1,U*out)
{
    U raw,table,target;U args[2]={object,arg1};
    r->stop_pc=loadpc;if(!e->read(e->ctx,loadpc,object,8,&raw))return 0;
    r->stop_pc=authpc;if(!e->auth(e->ctx,authpc,0,raw,blend(object,0xcda1),&table))return 0;
    if(checkpc&&strip(table)!=table){r->stop_pc=checkpc;return -3;}
    slot+=table;r->stop_pc=slotpc;if(!e->read(e->ctx,slotpc,slot,8,&raw))return 0;
    r->stop_pc=callpc;if(!e->auth(e->ctx,callpc,1,raw,blend(slot,diversity),&target))return 0;
    return e->call(e->ctx,callpc,target,argc,args,out)?1:0;
}
#define VC(obj,slot,div,lp,ap,sp,cp,bp,n,a1) do{int rc=vcall(e,r,(obj),0x##slot,0x##div,K(lp),K(ap),K(sp),K(cp),(bp),(n),(a1),&returned);if(rc!=1)return rc;}while(0)

/* AppleA7IOP's inherited +590 implementation. No lock, mailbox, timer,
 * queue or callback is treated as completed without its actual component. */
int sep_transport_post(Environment*e,U object,U message,U wait,U budget,Result*r)
{
    U v,count,timeout,returned=0,event,lock_object;
    U result=UINT64_C(0xe00002d7);
    LOAD(884ec30,object+0x121,1,v);
    if(v){r->x0=result-0x10;return 1;}
    LOAD(884ec58,object+0x108,1,v);
    if(!v){r->x0=result;return 1;}
    LOAD(884ec60,object+0x158,4,timeout);
    LOAD(884ec64,object+0x133,1,v);
    if(v){r->x0=result;return 1;}
    VC(object,5f0,b86a,884ec74,884ec80,884ec8c,884eca0,0,1,0);
    LOAD(884eca4,object+0x148,4,count);
    goto test_count;
retry_test:
    VC(object,688,7a3a,884ed78,884ed84,884ed90,884eda4,0,1,0);
    if((uint32_t)returned&1){count=8;goto enqueue;}
    if(!(uint32_t)wait||!(uint32_t)timeout)goto exhausted;
    LOAD(884edb4,object+0x108,1,v);
    if(!v){CALL(884ef1c,K(88524ec),0,0);return -4;}
    LOAD(884edbc,object+0x14c,4,v);event=object+0x148;
    if(v){
        LOAD(884edc4,object+0x154,4,v);
        CALL(884edd4,K(80442f0),4,event,0,1,v);
    }else{CALL(884ede4,K(804410c),2,event,0);}
    LOAD(884ede8,object+0xf0,8,lock_object);
    VC(lock_object,c0,53c8,884edec,884edf8,884edfc,884ee0c,0,1,0);
    if(!((uint32_t)returned&1)){
        VC(object,618,c6dd,884ee14,884ee20,884ee2c,884ee40,0,1,0);
    }
    VC(object,5f8,f698,884ee44,884ee50,884ee5c,884ee70,0,1,0);
    CALL(884ee78,K(8049c3c),1,0);
    timeout=(uint32_t)timeout-((uint32_t)returned==1);
    VC(object,5f0,b86a,884ee88,884ee94,884eeb0,884eec0,K(884eea8),1,0);
    LOAD(884eec4,object+0x148,4,count);
test_count:
    if(!count){if(!budget--){r->stop_pc=K(884ed78);return -2;}goto retry_test;}
enqueue:
    count=(uint32_t)(count-1);STORE(884ecb0,object+0x148,4,count);
    VC(object,638,a50b,884ecb4,884ecc0,884eccc,884ece4,0,2,message);
    CALL(884ecf0,K(8851978),2,object+0x90,message);
    VC(object,5f8,f698,884ecf4,884ed00,884ed1c,884ed2c,K(884ed14),1,0);
    VC(object,688,7a3a,884ed30,884ed3c,884ed58,884ed68,K(884ed50),1,0);
    r->x0=0;return 1;
exhausted:
    VC(object,5f8,f698,884eed8,884eee4,884eef0,884ef04,0,1,0);
    r->x0=(uint32_t)timeout?(uint32_t)(result+4):(uint32_t)(result-1);return 1;
}

/* The complete first basic block of AppleA7IOPNub::create. A post-allocation
 * return belongs to the allocator component, never a success stub here. */
int sep_nub_create_prefix(Environment*e,U incoming_x0,U provider,Result*r)
{
    U returned;(void)incoming_x0;(void)provider;
    CALL(884f6b0,K(8581240),2,K(7b1eb10),0x98);
    r->x0=returned;r->stop_pc=K(884f6b4);return 2;
}
