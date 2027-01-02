/* XNU10063.141.1 thread.c:348..356; zalloc.c:7132..7139,7200..7240.
 * This readable front end preserves the actual protected-copy dependency. */
#include "thread_ro_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vm_thread_ro_initialize_result*r;jmp_buf j;} S;
static void stop(S*s,unsigned st,U pc,U a,U n){s->r->status=st;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->j,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(S*s,U pc,U a,U v){if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,8,v))stop(s,2,pc,a,8);s->r->writes++;}
static void callee(S*s,U pc,U target,const U args[8],unsigned mask){
 s->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};
 memcpy(s->r->pending.arguments,args,8*sizeof(U));stop(s,4,target,target,0);
}
static void update_ro(S*s,U element,U source,U size,U fp){
 U end=source+size;
 if(source>=fp){
  U stack_size=get(s,K(808dff8),K(7a8cb00),8);
  U stack_end=(fp+stack_size-1)&(0-stack_size);
  if(end<stack_end){
   /* pmap_ro_zone_memcpy's first operation is a real libsptm VA query.
    * Do not turn the returned RO element into a writable alias. */
   (void)get(s,K(87269a4),K(7ad6468),1);
   stop(s,4,K(87269a8),K(87269a8),0);
  }
 }
 /* The alternate source validator checks RO metadata / const mappings.
  * It remains an exact boundary rather than accepting an arbitrary source. */
 (void)element;stop(s,4,K(808e018),K(808e018),0);
}
int vm_thread_ro_initialize_reference(const mapper_bus*b,U entry,const U x[31],U sp,vm_thread_ro_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r};
 if(!x){r->status=4;r->stop=entry;r->missing=entry;return 4;}
 r->thread=x[19];r->parent_task=x[20];r->template_address=sp+0x10;
 if(setjmp(s.j))return(int)r->status;
 if(entry==K(806c8a0)){
  put(&s,K(806c8a0),sp+0x10,x[19]);r->template_owner_written=1;
  put(&s,K(806c8a4),sp+0x38,x[20]);
  U zone=K(ab60f40)+3*0xc0,stats=get(&s,K(808de84),zone+8,8);
  U a[8]={zone,stats,0x8004};callee(&s,K(808de88),K(8088eb0),a,7);
 }else if(entry==K(806c8b4)){
  r->element=x[0];put(&s,K(806c8b8),x[19]+0x3e0,x[0]);r->thread_pointer_published=1;
  update_ro(&s,x[0],sp+0x10,0x60,sp-0x10);
 }else if(entry==K(808dff8)){
  r->thread=0;r->parent_task=0;r->element=x[21];r->template_address=x[20];
  update_ro(&s,x[21],x[20],x[19],x[29]);
 }else stop(&s,4,entry,entry,0);
 return(int)r->status;
}

int vm_thread_ro_stack_initialize_reference(const mapper_bus*b,U sp,U ret,vm_thread_ro_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r};
 if(setjmp(s.j))return(int)r->status;
 /* Actual stack_init defaults precede its parser; parsing still must return
  * before this lifecycle is usable by the later source validator. */
 put(&s,K(8052c38),K(7a8cb00),0x4000);
 put(&s,K(8052c44),K(79d2f88),UINT64_C(0xffffffffffffc000));
 U boot=get(&s,K(8052c4c),K(7ad5568),8);
 U first=get(&s,K(87013a4),boot+0x6c,1);
 if(first)stop(&s,4,K(87013ac),K(87013ac),0);
 U size=get(&s,K(8052c80),K(7a8cb00),8);
 U rounded=size+0x3fff;
 if(rounded<size)stop(&s,4,K(8052ce4),K(8052ce4),0);
 rounded&=UINT64_C(0xffffffffffffc000);
 if(size<rounded)stop(&s,4,K(8052d00),K(8052d00),0);
 U pow2=size;
 if(size&(size-1)){
  pow2=1;
  while(pow2<size&&pow2)pow2<<=1;
 }
 put(&s,K(8052cc8),K(79d2f80),pow2-1);
 put(&s,K(8052cd0),K(79d2f88),0-pow2);
 (void)sp;r->value=0;r->returned=1;r->stop=ret;return 0;
}
