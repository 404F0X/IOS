/* Raw-bound continuation of vm_map_init after all four real constructors.
 * Public source: XNU10063.141.1/osfmk/vm/vm_map.c:1207..1256. */
#include "early_map_cram_sequence.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;early_map_cram_sequence_result*r;
 const upl_context_free_cpu*cpu;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void stop(S*s,unsigned code,U pc,U a,U n){
 s->r->status=code;s->r->stop=pc;s->r->missing=a;s->r->width=n;
 longjmp(s->escape,1);
}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;
}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;
}
static void cram(S*s,const U x[31],U ret,unsigned i){
 early_map_cram_result*z=&s->r->last_cram;s->r->zones[i]=x[0];
 vm_early_map_cram_reference(s->b,K(8731890),x,ret,s->cpu,s->profile,s->invoke,s->opaque,z);
 s->r->reads+=z->reads;s->r->writes+=z->writes;s->r->actions+=z->actions;
 if(z->status||!z->returned){s->r->pending=z->pending;
  stop(s,z->status?z->status:4,z->stop,z->missing,z->width);}
 s->r->elements[i]=z->free_elements;s->r->pages+=z->pages;
 s->r->completed_crams++;
}
int vm_early_map_cram_sequence_reference(const mapper_bus*b,const U x[31],U ret,
 const upl_context_free_cpu*cpu,unsigned profile,service_table_invoke_fn invoke,
 void*opaque,early_map_cram_sequence_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r,.cpu=cpu,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.escape))return r->status;
 U a[31]={0};memcpy(a,x,sizeof(a));
 cram(&s,a,K(873514c),0);
 a[1]=get(&s,K(8735150),K(ac68d98),8);
 a[2]=get(&s,K(8735158),K(ac68da0),8);a[0]=x[19]+0xc0;
 cram(&s,a,K(8735164),1);
 a[1]=get(&s,K(8735168),K(ac68da8),8);
 a[2]=get(&s,K(8735170),K(ac68db0),8);a[0]=x[19]+0x180;
 cram(&s,a,K(873517c),2);
 U maps=get(&s,K(873517c),x[20]+0xd90,8)>>14;
 U entries=get(&s,K(8735184),K(ac68da0),8)>>14;
 U holes=get(&s,K(873518c),K(ac68db0),8)>>14;
 U n=(uint32_t)(maps+entries+holes);r->stolen_delta=n;
 U count=get(&s,K(87351a0),K(ab5dbfc),4);
 put(&s,K(87351a8),K(ab5dbfc),4,(uint32_t)(count-n));
 count=get(&s,K(87351b0),K(ab81d94),4);
 put(&s,K(87351b8),K(ab81d94),4,(uint32_t)(count-n));
 U nocow=get(&s,K(87351c0),K(79d6730),4);
 if(nocow){
  put(&s,K(87351d4),K(ab5cfa0),8,0x1b8e);
  U boot=get(&s,K(87351dc),K(7ad5568),8);
  r->pending=(service_table_call){.pc=K(87351f4),.target=K(870136c),
   .arguments={boot+0x6c,K(70559f2),K(ab5cfa0),8,0},
   .defined_argument_mask=31,.return_pc=K(87351f8)};
  service_table_callee_result cr={.status=4,.stop=K(870136c),.missing=K(870136c)};
  if(invoke)invoke(opaque,&r->pending,&cr);
  if(cr.status||!cr.returned)stop(&s,cr.status?cr.status:4,cr.stop,cr.missing,cr.width);
  memset(&r->pending,0,sizeof(r->pending));
 }
 U old0=get(&s,K(87351fc),K(abe98f0),8),old1=get(&s,K(87351fc),K(abe98f8),8);
 U mask0=get(&s,K(8735204),K(700ea60),8),mask1=get(&s,K(8735204),K(700ea68),8);
 put(&s,K(873520c),K(abe98f0),8,old0|mask0);
 put(&s,K(873520c),K(abe98f8),8,old1|mask1);
 r->stop=ret;r->returned=1;return 0;
}
