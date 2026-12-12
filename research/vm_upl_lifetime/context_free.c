/* XNU10063.141.1 zalloc.c:6048,6239,6348 and vm_pageout.c:5670,5706.
 * Metadata and exact branch/order bound to21G93 words. The per-CPU release
 * algorithm is the existing vm_upl_lifetime/readable.c small_zone_free_projection
 * split after ownership selection and adapted to PC-aware strict callbacks. */
#include "context_free.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ZBASE K(ab60f40)
#define SEC K(79d69a8)
typedef struct {const mapper_bus*b;upl_context_free_result*r;
 service_table_invoke_fn invoke;void*opaque;const upl_context_free_cpu*cpu;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U missing,U width){h->r->status=s;h->r->stop=pc;
 h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);
 h->r->writes++;}
static void call(H*h,U pc,U target,const U a[8],unsigned mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=ret};
 memcpy(c->arguments,a,sizeof(c->arguments));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));h->r->reached_boundary=1;h->r->stop=ret;
}
static U thread(H*h){U v=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,K(8088418),UINT64_C(0xd538d088),&v))
  halt(h,3,K(8088418),UINT64_C(0xd538d088),0);
 h->r->actions++;h->r->thread=v;return v;}
static U security_offset(U delta){return((delta*UINT64_C(0x1555556))>>30)&UINT64_C(0x3fffffffc);}
static void clear(H*h,U a,U n){
 if(n<0x80){
  U whole=n>>3;for(U j=0;j<whole;j++)put(h,K(7fc0cfc),a+j*8,8,0);
  for(U j=whole*8;j<n;j++)put(h,K(7fc0d10),a+j,1,0);
 }else{
  for(unsigned j=0;j<8;j++)put(h,K(7fc0c20)+(j/2)*4,a+j*8,8,0);
  U aligned=(a+0x40)&~UINT64_C(63),end=a+n,after=aligned+0x40;
  if(end>after){
   if(!h->cpu){h->r->reached_boundary=1;halt(h,4,K(7fc0c48),K(7fc0c48),0);}
   const upl_context_free_cpu*c=h->cpu;U d=c->dczid_el0;
   if(!c->el1_allowed||(d&~UINT64_C(31))||(d&16)||!c->zva)
    halt(h,3,K(7fc0c48),UINT64_C(0xd50b7423),0);
   U block=UINT64_C(4)<<(d&15),cursor=aligned,remaining=end-after;
   do{
    U target=cursor&~(block-1);
    if(!c->zva(c->opaque,K(7fc0c48),UINT64_C(0xd50b7423),cursor,target,block))
     halt(h,2,K(7fc0c48),target,block);
    h->r->writes+=block;h->r->actions++;cursor+=0x40;
    U old=remaining;remaining-=0x40;if(old<=0x40)break;
   }while(1);
  }
  U tail=end-0x40;for(unsigned j=0;j<8;j++)put(h,K(7fc0c5c)+(j/2)*4,tail+j*8,8,0);
 }
}
static void free_ext(H*h,U zone,U stats,U p,U combined,U ret){
 upl_context_free_result*r=h->r;r->zone=zone;r->stats=stats;r->pointer=p;r->size=combined;
 U base=get(h,K(80883a4),K(79d3b18),8);
 U low=get(h,K(80883ac),K(79d3ab0),8),high=get(h,K(80883ac),K(79d3ab8),8);
 if(p<low||p>=high)goto bad_member;
 U index=(p>>14)&UINT32_MAX;
 U meta=get(h,K(80883c4),base+index*16,2);r->metadata=meta;
 if(ZBASE+(meta&0x3ff)*0xc0!=zone)goto bad_member;
 U off=get(h,K(80883e8),zone+0x36,2),local=(p&0x3fff)-off;
 if((meta&0xf000)==0xe000)local+=get(h,K(8088400),base+index*16+2,1)<<14;
 U reciprocal=get(h,K(8088408),zone+0x30,4);
 if((uint32_t)(reciprocal*local)>=(uint32_t)reciprocal)goto bad_member;
 U t=thread(h),depth=get(h,K(808841c),t+0x1a8,4);
 put(h,K(8088424),t+0x1a8,4,depth+1);
 U cpu=get(h,K(8088428),t+0x1a0,8);U cpuno=get(h,K(808842c),cpu,2);
 U delta=(U)(uint32_t)(int32_t)(int16_t)cpuno<<14;
 U freed=get(h,K(8088438),stats+delta+8,8);put(h,K(8088440),stats+delta+8,8,freed+combined);
 U cache=get(h,K(8088444),zone+0x40,8);
 if(!cache){U a[8]={zone,p};call(h,K(8088514),K(8088a34),a,3,ret);return;}
 cache+=delta;r->cache=cache;
 U count=get(h,K(8088450),cache+6,2),cap=get(h,K(8088458),K(79d67b8),2),slots=0;
 if(count>=cap){
  U allocated=get(h,K(80884a0),cache+4,2);
  if(allocated>=cap){U a[8]={zone,cache,p,combined};call(h,K(80884e8),K(8088518),a,15,K(80884ec));return;}
  U oldalloc=get(h,K(80884ac),cache+8,8),oldfree=get(h,K(80884ac),cache+0x10,8);
  put(h,K(80884b0),cache+4,2,count);put(h,K(80884b4),cache+6,2,allocated);
  put(h,K(80884b8),cache+8,8,oldfree);put(h,K(80884b8),cache+0x10,8,oldalloc);count=allocated;
 }
 slots=get(h,K(8088464),cache+0x10,8);put(h,K(808846c),cache+6,2,count+1);
 put(h,K(8088470),slots+count*8,8,p);
 depth=get(h,K(8088474),t+0x1a8,4);
 if(!depth){U a[8]={0};call(h,K(80884c4),K(8736d80),a,0,K(80884c8));return;}
 depth=(uint32_t)(depth-1);put(h,K(8088480),t+0x1a8,4,depth);
 if(!depth){cpu=get(h,K(8088488),t+0x1a0,8);U flags=get(h,K(808848c),cpu+0x44,1);
  if(flags&4){U a[8]={0};call(h,K(80884d4),K(815e44c),a,0,ret);return;}}
 r->returned=1;r->stop=ret;return;
bad_member:;
 U a[8]={zone,p};call(h,K(80884dc),K(8732a50),a,3,K(80884e0));
}
static void typed(H*h,U view,U p,U ret){
 upl_context_free_result*r=h->r;r->view=view;r->pointer=p;
 if(!p){r->returned=1;r->stop=ret;return;}
 U zone=get(h,K(808d6b8),view,8);r->zone=zone;U delta=zone-ZBASE;
 if((delta>>7)>=0x40b){U a[8]={zone};call(h,K(808d7f4),K(87326d0),a,1,K(808d7f8));return;}
 U sec=get(h,K(808d6f4),SEC+security_offset(delta),4);
 U table=get(h,K(808d700),K(79d3b18),8);
 U meta=get(h,K(808d708),table+((p>>14)&UINT32_MAX)*16,2)&0x3ff;r->metadata=meta;
 U metazone=ZBASE+meta*0xc0,stats=0,size=0;
 if((sec&0x300)!=0x200&&metazone!=zone){
  U zsig=get(h,K(808d770),view+0x38,8),diff=zsig-ZBASE;
  if(diff>0x257f){U a[8]={zsig};call(h,K(808d7fc),K(87326d0),a,1,K(808d800));return;}
  U metasig=get(h,K(808d78c),SEC+meta*4+2,2),viewsig=get(h,K(808d7a0),SEC+security_offset(diff)+2,2);
  if(viewsig==metasig){
   zone=get(h,K(808d7ac),metazone,8);size=get(h,K(808d7b0),zone+0x34,2);
   stats=get(h,K(808d7bc),metazone+8,8);
  }else{
   U shared=get(h,K(808d7c4),view+0x30,8);
   zone=get(h,K(808d7c8),shared,8);stats=get(h,K(808d7c8),shared+8,8);
   size=get(h,K(808d7cc),zone+0x34,2);
  }
 }else{size=get(h,K(808d728),zone+0x34,2);stats=get(h,K(808d72c),view+8,8);}
 r->zone=zone;r->size=size;r->stats=stats;
 /* bzero and zfree_ext execute directly, rather than return or write receipts. */
 clear(h,p,size);free_ext(h,zone,stats,p,size,ret);
}
int upl_kernel_bzero_reference_cpu(const mapper_bus*b,U pointer,U bytes,U ret,const upl_context_free_cpu*cpu,
 service_table_invoke_fn invoke,void*opaque,upl_context_free_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));out->pointer=pointer;out->size=bytes;
 H h={.b=b,.r=out,.invoke=invoke,.opaque=opaque,.cpu=cpu};
 if(!setjmp(h.escape)){
  if(bytes<0x80)halt(&h,4,K(7fc0d00),K(7fc0d00),0);
  clear(&h,pointer,bytes);out->stop=ret;out->returned=1;
 }
 return(int)out->status;
}
int upl_context_free_reference_cpu(const mapper_bus*b,U entry,const U a[4],U ret,const upl_context_free_cpu*cpu,
 service_table_invoke_fn invoke,void*opaque,upl_context_free_result*out){
 memset(out,0,sizeof(*out));H state={.b=b,.r=out,.invoke=invoke,.opaque=opaque,.cpu=cpu};
 if(setjmp(state.escape))return(int)out->status;
 if(entry==K(808d6a0))typed(&state,a[0],a[1],ret);
 else if(entry==K(808838c))free_ext(&state,a[0],a[1],a[2],a[3],ret);
 else halt(&state,4,entry,entry,0);
 return(int)out->status;
}
int upl_context_free_reference(const mapper_bus*b,U entry,const U a[4],U ret,
 service_table_invoke_fn invoke,void*opaque,upl_context_free_result*out){
 return upl_context_free_reference_cpu(b,entry,a,ret,NULL,invoke,opaque,out);
}
int upl_context_free_invoke(void*opaque,const service_table_call*c,service_table_callee_result*out){
 upl_context_free_bridge*h=opaque;
 if(c->target!=K(808d6a0)&&c->target!=K(808838c)){
  if(h->next)return h->next(h->opaque,c,out);
  *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
 }
 h->calls++;upl_context_free_reference(h->bus,c->target,c->arguments,c->return_pc,h->next,h->opaque,h->result);
 upl_context_free_result*r=h->result;h->reads+=r->reads;h->writes+=r->writes;h->actions+=r->actions;
 *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,.width=r->width,.status=r->status,.returned=r->returned};
 return !r->status&&r->returned;
}

typedef struct {const mapper_bus*b;const upl_context_free_cpu*cpu;
 service_table_invoke_fn next;void*opaque;upl_context_free_result*r;} CPUBridge;
static int invoke_cpu(void*opaque,const service_table_call*c,service_table_callee_result*out){
 CPUBridge*h=opaque;
 if(c->target!=K(808d6a0)){
  if(h->next)return h->next(h->opaque,c,out);
  *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
 }
 upl_context_free_reference_cpu(h->b,c->target,c->arguments,c->return_pc,h->cpu,h->next,h->opaque,h->r);
 upl_context_free_result*r=h->r;
 *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,
  .width=r->width,.status=r->status,.returned=r->returned};
 return !r->status&&r->returned;
}
int upl_context_free_cleanup_reference(const mapper_bus*b,const U x[31],U sp,
 const upl_context_free_cpu*cpu,service_table_invoke_fn next,void*opaque,upl_context_free_cleanup_result*out){
 memset(out,0,sizeof(*out));out->sp=sp;
 if(!x){out->status=4;out->stop=K(808d6a0);return 4;}
 memcpy(out->registers,x,sizeof(out->registers));
 CPUBridge bridge={b,cpu,next,opaque,&out->release};
 service_table_call c={.pc=K(8100584),.target=K(808d6a0),.return_pc=x[30],.defined_argument_mask=3};
 c.arguments[0]=x[0];c.arguments[1]=x[1];service_table_callee_result result={0};
 invoke_cpu(&bridge,&c,&result);
 if(result.status||!result.returned){out->status=result.status;out->stop=result.stop;
  out->missing=result.missing;out->width=result.width;return(int)out->status;}
 H state={.b=b,.r=&out->release};H*h=&state;
 if(setjmp(state.escape)){out->status=out->release.status;out->stop=out->release.stop;
  out->missing=out->release.missing;out->width=out->release.width;return(int)out->status;}
 if(x[30]!=K(8100588))halt(h,4,x[30],x[30],0);
 out->value=x[19];out->registers[0]=x[19];out->valid_registers=1;
 out->registers[29]=get(h,K(810058c),sp+0xc0,8);
 out->registers[30]=get(h,K(810058c),sp+0xc8,8);
 for(unsigned i=0;i<5;i++){
  U pc=K(8100590)+i*4,off=0xb0-i*0x10;
  out->registers[20+i*2]=get(h,pc,sp+off,8);
  out->registers[19+i*2]=get(h,pc,sp+off+8,8);
 }
 out->valid_registers|=UINT64_C(0x7ff80000);out->sp=sp+0xd0;
 out->stop=out->registers[30];out->returned=1;return 0;
}
