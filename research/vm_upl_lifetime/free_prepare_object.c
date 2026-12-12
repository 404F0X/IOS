#include "free_prepare_object.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_page_free_prepare_object_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void wakeup(H*h,U page){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=K(810a984),.target=K(8047c54),.return_pc=K(810a988),.arguments={page,0,0},.defined_argument_mask=7};
 service_table_callee_result v={.status=4,.stop=K(8047c54),.missing=K(8047c54)};if(h->invoke)h->invoke(h->opaque,c,&v);
 if(v.status||!v.returned)halt(h,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));
}
static void initialize(H*h,U page,U flags,unsigned array){
 U zero_pc=array?K(810a9d0):K(810a940),q0pc=array?K(810a9d8):K(810a948),q1pc=array?K(810a9e0):K(810a950);
 U vector_pc=array?K(810a9e4):K(810a954),flags_pc=array?K(810a9e8):K(810a958);
 put(h,zero_pc,page,8,0);put(h,zero_pc,page+8,8,0);
 U q0lo=get(h,q0pc,K(700eae0),8),q0hi=get(h,q0pc,K(700eae8),8);
 U q1lo=get(h,q1pc,K(700e780),8),q1hi=get(h,q1pc,K(700e788),8);
 put(h,vector_pc,page+0x10,8,q1lo);put(h,vector_pc,page+0x18,8,q1hi);
 put(h,vector_pc,page+0x20,8,q0lo);put(h,vector_pc,page+0x28,8,q0hi);
 put(h,flags_pc,page+0x24,4,flags&UINT64_C(0x08000000));h->r->initialized=1;
}
static void run(H*h,U page,U remove_hash,U ret){
 vm_page_free_prepare_object_result*r=h->r;U flags=get(h,K(810a900),page+0x2c,4);
 if(flags&4){
  vm_page_remove_reference(h->b,K(810a9f8),page,remove_hash,K(810a968),h->profile,h->invoke,h->opaque,&r->remove);
  r->reads+=r->remove.reads;r->writes+=r->remove.writes;r->actions+=r->remove.actions;
  if(r->remove.status||!r->remove.returned){r->pending=r->remove.pending;halt(h,r->remove.status?r->remove.status:4,r->remove.stop,r->remove.missing,r->remove.width);}
  r->removed=1;flags=get(h,K(810a968),page+0x2c,4);
 }
 U page_flags;
 if(flags&2){put(h,K(810a974),page+0x2c,4,flags&~UINT64_C(2));wakeup(h,page);page_flags=get(h,K(810a988),page+0x24,4);}
 else page_flags=get(h,K(810a90c),page+0x24,4);
 if(page_flags&UINT64_C(0x02000000)){
  put(h,K(810a994),page+0x24,4,page_flags&~UINT64_C(0x02000000));flags=get(h,K(810a998),page+0x2c,4);
  put(h,K(810a9a0),page+0x2c,4,flags|0x10);r->private_to_fictitious=1;
  U lo=get(h,K(810a9a8),K(79d88e0),8),hi=get(h,K(810a9b0),K(ab81af0),8);
  if(!(lo<=page&&page<hi))put(h,K(810a9c4),page+0x30,4,UINT32_MAX);
 }else if(!(get(h,K(810a914),page+0x2c,1)&0x10)){
  U lo=get(h,K(810a920),K(79d88e0),8),hi=get(h,K(810a928),K(ab81af0),8);unsigned array=lo<=page&&page<hi;
  U ppn=0;if(!array){ppn=get(h,K(810a938),page+0x30,4);r->preserved_ppn=ppn;}
  initialize(h,page,page_flags,array);
  if(!array)put(h,K(810a9c4),page+0x30,4,ppn);
 }
 r->stop=ret;r->returned=1;
}
int vm_page_free_prepare_object_reference(const mapper_bus*b,U page,U remove_hash,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_page_free_prepare_object_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));out->page=page;H h={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};if(!setjmp(h.escape))run(&h,page,remove_hash,ret);return(int)out->status;
}
