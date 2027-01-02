#include "object_lock.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_object_lock_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){
 h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;
 longjmp(h->escape,1);
}
static U get(H*h,U pc,U address,unsigned width){U v=0;
 if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,address,width,&v))halt(h,1,pc,address,width);
 h->r->reads++;return width<8?v&((UINT64_C(1)<<(8*width))-1):v;
}
static void put(H*h,U pc,U address,unsigned width,U v){
 if(width<8)v&=(UINT64_C(1)<<(8*width))-1;
 if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,address,width,v))halt(h,2,pc,address,width);
 h->r->writes++;
}
static U call(H*h,U pc,U target,const U args[8],U mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static void exclusive(H*h,U lock,U ret){
 upl_object_lock_result*r=h->r;U thread=0,value=lock;r->lock=lock;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,MAPPER_MRS,K(802dc28),UINT64_C(0xd538d094),&thread))
  halt(h,3,K(802dc28),UINT64_C(0xd538d094),0);
 r->actions++;r->thread=thread;
 U high=get(h,K(802dc30),lock+0xa,2);
 if(!(high&0x40)){
  if(!get(h,K(802dc38),thread+0x1a8,4)){
   U a[8]={K(704e6d3)};value=call(h,K(802dc58),K(872d078),a,1,K(802dc5c));
   /* The real panic fallthrough joins the counter-increment block. */
  }else goto acquire;
 }
 {uint32_t count=(uint32_t)get(h,K(802dc5c),thread+0x204,4);
  put(h,K(802dc64),thread+0x204,4,count+1);}
acquire:
 for(;;){
  uint32_t old=(uint32_t)get(h,K(802dc68),lock+8,4);r->previous=old;
  if(old&UINT32_C(0xdffff)){
   U a[8]={lock,0};value=call(h,K(802dc9c),K(802d608),a,3,K(802dca0));
   if(!(uint32_t)value)goto returned;
   break;
  }
  uint32_t desired=old|UINT32_C(0x80000);r->next=desired;r->attempts++;
  if(h->profile!=UPL_LOCK_SERIAL_SINGLE_PE)halt(h,3,K(802dc80),UINT64_C(0x88eb7d0a),0);
  uint32_t observed=(uint32_t)get(h,K(802dc80),lock+8,4);
  put(h,K(802dc80),lock+8,4,observed==old?desired:observed);
  if(observed==old)break;
 }
 put(h,K(802dca8),lock+0xc,4,get(h,K(802dca4),thread+0x4a0,4));
returned:
 r->value=value;r->stop=ret;r->returned=1;
}
int upl_object_lock_reference(const mapper_bus*bus,U entry,U object_or_lock,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,upl_object_lock_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));H h={.b=bus,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(h.escape))return(int)out->status;
 U lock=object_or_lock;
 if(entry==K(80e9f58)){
  out->object=object_or_lock;
  if(get(&h,K(80e9f70),K(ab5d048),8)==object_or_lock){
   U value=get(&h,K(80e9f80),K(ab5d008),4);put(&h,K(80e9f88),K(ab5d008),4,value+1);
   value=get(&h,K(80e9f90),K(ab51dc8),4);put(&h,K(80e9f98),K(ab51dc8),4,value+1);
   (void)get(&h,K(80e9fa0),K(ab2c428),4);
   halt(&h,4,K(80e9fac),UINT64_C(0xdac123f0),0);
  }
  lock=object_or_lock+8;
 }else if(entry!=K(802dc10))halt(&h,4,entry,entry,0);
 exclusive(&h,lock,ret);return(int)out->status;
}
