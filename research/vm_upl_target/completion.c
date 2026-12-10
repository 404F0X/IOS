/* Readable finite upl_deallocate fast path. Public XNU 10063.141.1 semantics;
 * target142.1 offsets, widths, callback authentication and operation order.
 * External callbacks remain boundaries; no callback/destroy/lock service stub.
 */
#include <stdint.h>
#include <stddef.h>
#define K UINT64_C(0xfffffe0000000000)
typedef int (*read_fn)(uint64_t pc,uint64_t address,void *value,unsigned width);
typedef int (*write_fn)(uint64_t pc,uint64_t address,const void *value,unsigned width);
typedef int (*auth_fn)(uint64_t pc,uint32_t word,uint64_t target,uint64_t modifier,uint64_t *result);
typedef struct { uint64_t pc,x0,x1,lr,sp,kind,detail; } completion_result;
/* kind:0 normal return,1 callback,2 destroy,3 slow lock/unlock,4 bus,
 * 5 architecture input absent,6 vector path outside this readable slice. */
static uint64_t load(read_fn rd,completion_result *r,uint64_t pc,uint64_t a,unsigned n) {
 uint64_t v=0;
 if(!rd(K+pc,a,&v,n)){r->kind=4;r->pc=K+pc;r->detail=a;}
 return v;
}
static int store(write_fn wr,completion_result *r,uint64_t pc,uint64_t a,uint64_t v,unsigned n) {
 if(wr(K+pc,a,&v,n))return 1;
 r->kind=4;r->pc=K+pc;r->detail=a;return 0;
}
#define READ(dst,pc,address,width) do{dst=load(rd,r,pc,address,width);if(r->kind)return -1;}while(0)
#define WRITE(pc,address,value,width) do{if(!store(wr,r,pc,address,value,width))return -1;}while(0)
int upl_deallocate_readable(read_fn rd,write_fn wr,auth_fn auth,uint64_t upl,uint64_t thread,
                           uint64_t sp,uint64_t return_pc,completion_result *r) {
 uint64_t owner,observed,refs,flags,context;
 *r=(completion_result){.sp=sp-0x40};
 READ(owner,0x80f96cc,thread+0x4a0,4);
 READ(observed,0x80f96d4,upl+8,8);
 if(observed){r->pc=K+0x802bd98;r->x0=upl;r->x1=thread;r->kind=3;return 0;}
 WRITE(0x80f96d4,upl+8,owner,8);
 READ(refs,0x80f96e0,upl+0x10,4);
 refs=(uint32_t)(refs-1);
 WRITE(0x80f96e8,upl+0x10,refs,4);
 if(!refs){
  READ(flags,0x80f971c,upl+0x19,1);
  if(flags&0x40){r->pc=K+0x80f9724;r->kind=6;return 0;}
 }
 uint64_t unlock_pc=refs?0x80f96f0:0x80f9780;
 READ(owner,unlock_pc,thread+0x4a0,4);
 uint64_t cas_pc=refs?0x80f96fc:0x80f978c;
 READ(observed,cas_pc,upl+8,4);
 if((uint32_t)observed!=(uint32_t)owner){
  r->pc=K+0x802ca00;r->x0=upl;r->x1=thread;r->kind=3;return 0;
 }
 WRITE(cas_pc,upl+8,0,4);
 if(refs){r->pc=return_pc;r->sp=sp;r->kind=0;return 0;}
 READ(context,0x80f9798,upl+0x50,8);
 if(context){
  uint64_t pair[2]={0,0},error,target;
  if(!rd(K+0x80f97a0,context,pair,16)){
   r->kind=4;r->pc=K+0x80f97a0;r->detail=context;return -1;
  }
  READ(error,0x80f97a4,context+0x10,4);
  r->x0=pair[0];r->x1=(uint32_t)error;
  if(!auth(K+0x80f97ac,0xd73f0931,pair[1],0xd507,&target)){
   r->kind=5;r->pc=K+0x80f97ac;r->detail=pair[1];return 0;
  }
  r->pc=target;r->lr=K+0x80f97b0;r->kind=1;return 0;
 }
 r->pc=K+0x80f9834;r->x0=upl;r->sp=sp;r->lr=return_pc;r->kind=2;return 0;
}
