/* Public-XNU-shaped interrupt mask and uncontended spin operations.
 * All architectural/thread/lock values are caller-supplied Bus inputs.
 * No IRQ delivery, scheduler progress or successful contended wait exists. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);
 int(*arch)(void*,U,uint32_t,U*);int(*cas)(void*,U,U,U,U,U*);}Environment;
typedef struct{U x0,stop_pc;}Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define AR(pc,w,v) do{r->stop_pc=K(pc);if(!e->arch(e->ctx,K(pc),(w),&(v)))return 0;}while(0)
static int interrupt_state(Environment*e,U enable,Result*r){
 U old,thread,preemption,cpu,flags,ignored;
 AR(815ab40,0xd53b4233,old);
 if((uint32_t)enable&&(old&0x80)){
  AR(815ab50,0xd538d094,thread);LD(815ab54,thread+0x1a8,4,preemption);
  if(!preemption){
   LD(815ab64,thread+0x1a0,8,cpu);LD(815ab68,cpu+0x44,1,flags);
   if(flags&4){r->stop_pc=K(7ff5684);return -2;}
  }
  AR(815ab70,0xd50347ff,ignored);
 }else if(!(uint32_t)enable&&!(old&0x80)){AR(815ab80,0xd50347df,ignored);}
 r->x0=!(old&0x80);r->stop_pc=0;return 1;
}
static int spin(Environment*e,U lock,Result*r){
 U thread,preemption,owner,old;
 AR(8156848,0xd538d081,thread);LD(815684c,thread+0x1a8,4,preemption);
 ST(8156854,thread+0x1a8,4,(uint32_t)(preemption+1));LD(8156858,lock,8,owner);
 if(owner){AR(8156870,0xd503205f,old);r->stop_pc=K(802f9cc);return -2;}
 r->stop_pc=K(8156860);if(!e->cas(e->ctx,r->stop_pc,lock,0,thread,&old))return 0;
 if(old){r->stop_pc=K(802f9cc);return -2;}
 r->x0=lock;r->stop_pc=0;return 1;
}
static int unspin(Environment*e,U lock,Result*r){
 U thread,preemption,cpu,flags;
 ST(802fb90,lock,8,0); /* actual STLR: release, then preemption restoration */
 AR(802fb94,0xd538d088,thread);LD(802fb98,thread+0x1a8,4,preemption);
 if(!preemption){r->stop_pc=K(8736d80);return -2;}
 preemption=(uint32_t)(preemption-1);ST(802fba4,thread+0x1a8,4,preemption);
 if(!preemption){
  LD(802fbac,thread+0x1a0,8,cpu);LD(802fbb0,cpu+0x44,1,flags);
  if(flags&4){r->stop_pc=K(815e44c);return -2;}
 }
 r->x0=lock;r->stop_pc=0;return 1;
}
int interrupt_lock(Environment*e,U entry,U object,U arg,Result*r){
 U lock,old;int rc;
 if(entry==K(815ab30))return interrupt_state(e,arg,r);
 if(entry==K(8156844))return spin(e,object,r);
 if(entry==K(81568cc))return unspin(e,object,r);
 if(entry==K(884b3e4)){
  LD(884b3fc,object+0xd0,8,lock);
  rc=interrupt_state(e,0,r);if(rc!=1)return rc;old=r->x0;
  rc=spin(e,lock,r);if(rc!=1)return rc;
  ST(884b414,object+0xd8,4,old);r->stop_pc=0;return 1;
 }
 if(entry==K(884b428)){
  LD(884b438,object+0xd0,8,lock);LD(884b43c,object+0xd8,4,old);
  rc=unspin(e,lock,r);if(rc!=1)return rc;
  return interrupt_state(e,old,r);
 }
 return -3;
}
