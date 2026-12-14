/* Exact M4/17.6.1 words; public vm_object.c:493..582. Template bytes are
 * compiler input read through the Bus, never a completed-object fixture. */
#include "object_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_object_initialize_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned code,U pc,U a,U n){
 s->r->status=code;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);
}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;
}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;
}
static U add32(S*s,U pc,U a,U v,U word){
 if(s->profile!=1)stop(s,3,pc,word,4);
 U old=get(s,pc,a,4);put(s,pc,a,4,old+v);return old;
}
static void copy32(S*s,U readpc,U writepc,U object,U offset){
 U words[4];
 for(unsigned j=0;j<4;j++)words[j]=get(s,readpc,K(7014f70)+offset+j*8,8);
 for(unsigned j=0;j<4;j++)put(s,writepc,object+offset+j*8,8,words[j]);
}
static U packed(U object,U low){
 return ((U)((int64_t)(object-low)>>4)*UINT64_C(0xaaaaaaaaaaaaaaab))|UINT64_C(0x80000000);
}
static void initialize(S*s,U size,U object){
 vm_object_initialize_result*r=s->r;r->object=object;
 copy32(s,K(80e7364),K(80e7368),object,0xc0);
 U value=get(s,K(80e736c),K(7015050),8);put(s,K(80e7370),object+0xe0,8,value);
 copy32(s,K(80e7374),K(80e7378),object,0x80);
 copy32(s,K(80e737c),K(80e7380),object,0xa0);
 copy32(s,K(80e7384),K(80e7388),object,0x40);
 copy32(s,K(80e738c),K(80e7390),object,0x60);
 copy32(s,K(80e7394),K(80e7398),object,0);
 copy32(s,K(80e739c),K(80e73a0),object,0x20);
 U low=get(s,K(80e73ac),K(79d88e0),8),head;
 if(low<=object&&get(s,K(80e73b8),K(ab81af0),8)>object)head=packed(object,low);
 else head=(object+UINT64_C(0x20000000000))>>6;
 put(s,K(80e73ec),object,4,head);
 low=get(s,K(80e73f0),K(79d88e0),8);
 if(low<=object&&get(s,K(80e73fc),K(ab81af0),8)>object)head=packed(object,low);
 else head=(object+UINT64_C(0x20000000000))>>6;
 put(s,K(80e7430),object+4,4,head);r->packed_head=(uint32_t)head;
 put(s,K(80e7458),object+0xb8,8,object+0xb8);
 put(s,K(80e7458),object+0xc0,8,object+0xb8);
 U attr=object==K(abe9940)?K(79d6890):object==K(abe9a40)?K(79d6894):K(79d7724);
 U policy=get(s,K(80e7474),attr,4);
 U state=((policy>>15)&2)^0x42;
 value=get(s,K(80e748c),K(700da10),8);put(s,K(80e7490),object+8,8,value);
 put(s,K(80e7494),object+0x10,2,0);put(s,K(80e7498),object+0x12,2,state);
 put(s,K(80e749c),object+0x14,4,0);r->lock_state=state<<16;
 U count=add32(s,K(80e74b0),K(ab410e8),1,UINT64_C(0xb828014a));r->group_count=(uint32_t)(count+1);
 U flags=get(s,K(80e74b4),K(ab410d8),4);
 if(flags&UINT64_C(0x80000000)){
  U refs=add32(s,K(80e74c4),K(ab410d4),1,UINT64_C(0xb8280128));
  if((uint32_t)(refs+UINT64_C(0xf0000001))<=UINT32_C(0xf0000001)){
   r->pending=(service_table_call){.pc=K(80e74f8),.target=K(8738138),
    .arguments={K(ab410d4)},.defined_argument_mask=1,.return_pc=K(80e74fc)};
   stop(s,4,K(8738138),K(8738138),0);
  }
 }
 r->size=(size+0x3fff)&~UINT64_C(0x3fff);put(s,K(80e74e4),object+0x18,8,r->size);
 r->initialized++;
}
/* Inlined _vm_object_allocate in vm_object_memory_object_associate. Its
 * out-of-range first memq store precedes the +base encoding of the second
 * head; the rwlock type store also lies between the two head stores. */
static void initialize_inline(S*s,U size,U object){
 vm_object_initialize_result*r=s->r;r->object=object;
 copy32(s,K(80eef88),K(80eef8c),object,0xc0);
 U value=get(s,K(80eef90),K(7015050),8);put(s,K(80eef94),object+0xe0,8,value);
 copy32(s,K(80eef98),K(80eef9c),object,0x80);
 copy32(s,K(80eefa0),K(80eefa4),object,0xa0);
 copy32(s,K(80eefa8),K(80eefac),object,0x40);
 copy32(s,K(80eefb0),K(80eefb4),object,0x60);
 copy32(s,K(80eefb8),K(80eefbc),object,0);
 copy32(s,K(80eefc0),K(80eefc4),object,0x20);
 U low=get(s,K(80eefcc),K(79d88e0),8),head;
 if(low<=object&&get(s,K(80eefdc),K(ab81af0),8)>object){
  head=packed(object,low);put(s,K(80ef000),object,4,head);
 }else{
  put(s,K(80ef010),object,4,object>>6);
  head=(object+UINT64_C(0x20000000000))>>6;
 }
 value=get(s,K(80ef024),K(700da10),8);put(s,K(80ef02c),object+8,8,value);
 put(s,K(80ef030),object+4,4,head);r->packed_head=(uint32_t)head;
 put(s,K(80ef038),object+0xb8,8,object+0xb8);
 put(s,K(80ef038),object+0xc0,8,object+0xb8);
 U policy=get(s,K(80ef040),K(79d7724),4);
 U state=((policy>>15)&2)^0x42;
 put(s,K(80ef054),object+0x10,2,0);put(s,K(80ef058),object+0x12,2,state);
 put(s,K(80ef05c),object+0x14,4,0);r->lock_state=state<<16;
 U count=add32(s,K(80ef070),K(ab410e8),1,UINT64_C(0xb828014a));
 r->group_count=(uint32_t)(count+1);
 U flags=get(s,K(80ef074),K(ab410d8),4);
 if(flags&UINT64_C(0x80000000)){
  U refs=add32(s,K(80ef084),K(ab410d4),1,UINT64_C(0xb8280128));
  if((uint32_t)(refs+UINT64_C(0xf0000001))<=UINT32_C(0xf0000001))
   stop(s,4,K(80ef264),K(80ef264),0);
 }
 r->size=(size+0x3fff)&~UINT64_C(0x3fff);put(s,K(80ef0a4),object+0x18,8,r->size);
 r->initialized=1;
}
int vm_object_initialize_reference(const mapper_bus*b,U entry,U size,U object,U ret,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,vm_object_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.escape))return r->status;
 if(entry==K(80e7350))initialize(&s,size,object);
 else if(entry==K(80eef7c)){
  initialize_inline(&s,size,object);r->stop=K(80ef0a8);return 0;
 }
 else if(entry==K(87356ac)){
  put(&s,K(87356b4),K(abe9d48),8,K(abe9d48));put(&s,K(87356b4),K(abe9d50),8,K(abe9d48));
  put(&s,K(87356c0),K(abe9d58),8,K(abe9d58));put(&s,K(87356c0),K(abe9d60),8,K(abe9d58));
  initialize(&s,UINT64_C(0xfffffe9000000000),K(abe9940));
  initialize(&s,UINT64_C(0xfffffe9000000000),K(abe9a40));
  put(&s,K(87356f4),K(abe99b0),4,0);put(&s,K(87356f8),K(abe9ab0),4,0);
  U flags=get(&s,K(87356fc),K(abe99ec),4);put(&s,K(8735704),K(abe99ec),4,flags|0x1000000);
  initialize(&s,UINT64_C(0xfffffe9000000000),K(abe9b40));put(&s,K(8735720),K(abe9bb0),4,0);
  initialize(&s,UINT64_C(0xfffffe9000000000),K(abe9c40));put(&s,K(873573c),K(abe9cb0),4,0);
 }else stop(&s,4,entry,entry,0);
 r->stop=ret;r->returned=1;return 0;
}
