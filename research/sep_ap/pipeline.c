#include <stdint.h>
typedef uint64_t U;
typedef int(*Read)(void*,U,U,unsigned,U*);
typedef int(*Write)(void*,U,U,unsigned,U);
typedef int(*Auth)(void*,U,unsigned,U,U,U*);
typedef int(*Call)(void*,U,U,unsigned,const U*,U*);
typedef struct{void*ctx;Read read;Write write;Auth auth;Call call;} Environment;
typedef struct{U x0,stop_pc;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define R(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
static U blend(U address,unsigned diversity){return(address&UINT64_C(0xffffffffffff))|((U)diversity<<48);}

int sep_pipeline_status(Environment*e,U object,U unused,Result*r){
 U raw,table,target,value,args[2]={object,0x8110};(void)unused;
 R(884ac68,object,8,raw);
 r->stop_pc=K(884ac74);if(!e->auth(e->ctx,r->stop_pc,0,raw,blend(object,0xcda1),&table))return 0;
 U slot=table+0x640;R(884ac80,slot,8,raw);
 r->stop_pc=K(884ac94);if(!e->auth(e->ctx,r->stop_pc,1,raw,blend(slot,0xaaa7),&target))return 0;
 if(!e->call(e->ctx,r->stop_pc,target,2,args,&value))return 0;
 r->x0=((uint32_t)value>>17)&1;return 1;
}

/* The actual send trace entry tail-calls the previously recovered trace
 * body. A NULL trace buffer returns; a live buffer reaches its actual CAS.
 * No trace service return is supplied by this wrapper. */
int sep_pipeline_trace(Environment*e,U trace,U message,Result*r){
 U words,buffer,old,value,n,size,returned; (void)message;
 R(885197c,trace+0x14,4,words);(void)words;
 R(88516b0,trace,8,buffer);
 if(!buffer){r->x0=trace;return 1;}
 R(88516d0,trace+0x10,4,old);R(88516d4,trace+0x10,4,value);
 R(88516d8,trace+0x14,4,n);n=(uint32_t)(value+n+1);
 R(88516e4,trace+8,4,size);
 U quotient=size?(uint32_t)n/(uint32_t)size:0;n=(uint32_t)(n-quotient*size);
 U args[3]={old,n,trace+0x10};r->stop_pc=K(88516f8);
 if(!e->call(e->ctx,r->stop_pc,K(857cf9c),3,args,&returned))return 0;
 r->stop_pc=K(8851700);return 2;
}
