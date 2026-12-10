/* Native ASCWrapV6 leaf semantics. The callbacks provide a strict MMIO
 * backend. Each A64 GPR pair instruction performs two ordered 64-bit
 * accesses. There is no explicit doorbell, barrier or status polling in
 * these leaves; no hardware dequeue/commit side effect is manufactured. */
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

int asc_v6_write_inbox(Environment*e,U object,U input,Result*r){
 U base,low,high;r->x0=object;
 LOAD(884abfc,input,8,low);LOAD(884abfc,input+8,8,high);
 LOAD(884ac00,object+0x100,8,base);
 STORE(884ac0c,base+0x8800,8,low);STORE(884ac0c,base+0x8808,8,high);
 r->stop_pc=0;return 1;
}
static int call1(Environment*e,Result*r,U pc,U target,U arg,U*out){
 r->stop_pc=pc;return e->call(e->ctx,pc,target,1,&arg,out);
}
int asc_v6_lock(Environment*e,U object,U unused,Result*r){
 U lock,old,ignored;(void)unused;
 LOAD(884b3fc,object+0xd0,8,lock);
 if(!call1(e,r,K(884b404),K(815ab30),0,&old))return 0;
 if(!call1(e,r,K(884b410),K(8156844),lock,&ignored))return 0;
 STORE(884b414,object+0xd8,4,old);r->stop_pc=0;return 1;
}
int asc_v6_unlock(Environment*e,U object,U unused,Result*r){
 U lock,old,ignored;(void)unused;
 LOAD(884b438,object+0xd0,8,lock);LOAD(884b43c,object+0xd8,4,old);
 if(!call1(e,r,K(884b444),K(81568cc),lock,&ignored))return 0;
 if(!call1(e,r,K(884b464),K(815ab30),old,&r->x0))return 0;
 r->stop_pc=0;return 1;
}
static U blend(U a,unsigned d){return(a&UINT64_C(0xffffffffffff))|((U)d<<48);}
int asc_v6_workloop(Environment*e,U object,U unused,Result*r){
 U loop,raw,table,field,target;(void)unused;
 LOAD(884eb18,object+0xf0,8,loop);LOAD(884eb1c,loop,8,raw);
 r->stop_pc=K(884eb28);if(!e->auth(e->ctx,r->stop_pc,0,raw,blend(loop,0xcda1),&table))return 0;
 field=table+0xb0;LOAD(884eb2c,field,8,raw);
 r->stop_pc=K(884eb40);if(!e->auth(e->ctx,r->stop_pc,1,raw,blend(field,0x9b16),&target))return 0;
 if(!call1(e,r,K(884eb40),target,loop,&r->x0))return 0;
 r->stop_pc=0;return 1;
}
