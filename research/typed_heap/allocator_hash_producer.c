/* XNU10063.141.1 kalloc.c:3208..3258, vm_kern.c:664..669;
 * 21G93 lowering/offsets/words bind the exact hash writer872FAAC. */
#include "allocator_hash_producer.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {const mapper_bus*b;allocator_hash_producer_result*r;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;
 h->r->stop=B+pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U value=0;
 if(!h->b->read||!h->b->read(h->b->opaque,B+pc,a,n,&value))halt(h,1,pc,a,n);
 h->r->reads++;return n<8?value&((UINT64_C(1)<<(8*n))-1):value;}
static void put(H*h,U pc,U a,unsigned n,U value){if(n<8)value&=(UINT64_C(1)<<(8*n))-1;
 if(!h->b->write||!h->b->write(h->b->opaque,B+pc,a,n,value))halt(h,2,pc,a,n);
 h->r->writes++;}
static U call(H*h,U pc,U target,const U arguments[8],unsigned mask,U ret){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=B+pc,.target=B+target,
  .defined_argument_mask=mask,.return_pc=B+ret};memcpy(c->arguments,arguments,8*sizeof(U));h->r->calls++;
 service_table_callee_result r={.stop=B+target,.status=4};
 if(!h->invoke&&target==0x8085140){
  U thread=0;if(!h->b->action||!h->b->action(h->b->opaque,MAPPER_MRS,B+0x8085170,
   UINT32_C(0xd538d099),&thread))halt(h,3,0x8085170,UINT32_C(0xd538d099),8);
  h->r->actions++;halt(h,4,0x8085174,B+0x8085174,0);
 }
 if(!h->invoke||!h->invoke(h->opaque,c,&r)||r.status||!r.returned){
  h->r->status=r.status?r.status:4;h->r->stop=r.stop;h->r->missing=r.missing;h->r->width=r.width;longjmp(h->escape,1);}
 memset(c,0,sizeof(*c));return r.value;
}
static void common(H*h,U heap,U parent,U pc){
 U start=get(h,pc,parent+6,2);put(h,pc+4,heap+0x16,2,start);
 U id=get(h,pc+8,parent,1);put(h,pc+12,heap+0x10,1,id);
 U tag=get(h,pc+16,parent+2,2);put(h,pc+20,heap+0x12,2,tag);
 U args[8]={B+0xab610c0,0x20,7};U stats=call(h,pc+40,0x8085140,args,7,pc+44);
 put(h,pc+44,heap,8,stats);h->r->value=stats;U count=get(h,pc+52,B+0x79d6980,4);
 put(h,pc+60,B+0x79d6980,4,(uint32_t)(count+1));
}
static void hash_tail(H*h,U heap,U parent,U random){
 U ranges=get(h,0x872fa90,B+0x79d6670,4);
 uint32_t value=(uint32_t)random,masked=value&0x3fff;
 /* AArch64 UDIV gives zero for divisor0; retain that raw behavior, not a
  * host-language divide-by-zero or invented validation/panic. */
 uint32_t quotient=ranges?masked/(uint32_t)ranges:0;
 uint32_t range=value-quotient*(uint32_t)ranges+1;
 uint32_t hash=(value&0x8000)|(range&0xff)|0x4000;
 h->r->hash=hash;put(h,0x872faac,heap+0x14,2,hash);
 U views=get(h,0x872fab0,parent+8,8);put(h,0x872fab4,heap+0x18,8,views);
 put(h,0x872fab8,parent+8,8,heap);h->r->value=random;
}
static void var_post_stats(H*h,U heap){
 uint32_t heaps=(uint32_t)get(h,0x872fa28,B+0x79d1a20,2);
 uint32_t ptrs=(uint32_t)get(h,0x872fa30,B+0x79d1a24,2);
 U random=get(h,0x872fa38,B+0xabe98e0,8);
 if(!random){U args[8]={0};random=call(h,0x872fa40,0x81383c4,args,0,0x872fa44);}
 uint32_t divisor=((heaps+~ptrs)&0xffff)+1;
 put(h,0x872fa50,B+0xabe98e0,8,random>>32);
 uint32_t lower=(uint32_t)random,remainder=lower-(lower/divisor)*divisor;
 U parent=B+0x79d74b0+((remainder+3)&0xffff)*0x18;h->r->selected_parent=parent;
 U start=get(h,0x872fa7c,parent,2);put(h,0x872fa80,heap+0x16,2,start);
 U args[8]={0};random=call(h,0x872fa84,0x81383c4,args,0,0x872fa88);
 hash_tail(h,heap,parent,random);
}
int allocator_hash_producer_reference(const mapper_bus*bus,U entry,const U x[31],U ret,
 service_table_invoke_fn invoke,void*opaque,allocator_hash_producer_result*out){
 memset(out,0,sizeof(*out));H state={.b=bus,.r=out,.invoke=invoke,.opaque=opaque},*h=&state;
 if(setjmp(h->escape))return(int)out->status;
 U heap=entry==B+0x872facc||entry==B+0x872f9c4?x[0]:x[19];out->heap=heap;
 if(entry==B+0x872facc){
  U id=get(h,0x872fae4,heap+0x10,1);
  if(id==2){
   common(h,heap,B+0x7ad5e70,0x872faf8);
   U views=get(h,0x872fb38,B+0x7ad5e78,8);put(h,0x872fb3c,heap+0x18,8,views);
   put(h,0x872fb40,B+0x7ad5e78,8,heap);out->stop=ret;out->returned=1;return 0;
  }
  if(id!=3)halt(h,4,0x872d078,0,0);
  common(h,heap,B+0x79d6998,0x872f9e4);var_post_stats(h,heap);
 }else if(entry==B+0x872f9c4){common(h,heap,B+0x79d6998,0x872f9e4);var_post_stats(h,heap);}
 else if(entry==B+0x872fa24)var_post_stats(h,heap);
 else if(entry==B+0x872fa88){out->selected_parent=x[20];hash_tail(h,heap,x[20],x[0]);}
 else halt(h,5,entry-B,entry,0);
 out->stop=ret;out->returned=1;return 0;
}
