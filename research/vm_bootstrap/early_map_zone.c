/* XNU vm_map.c:1165, vm_init.c:109..140 and zalloc.c:9213,9434.
 * Reserved/default initialization reuses typed_heap/permanent_zone_init.c's
 * algorithm, generalized for the actual reserved ID15 and PC-aware Bus.
 * Name/stats/granule/self logic reuses avd/communication_zone_phase.c's
 * normal-zone algorithm; exact accesses and flags are target-bound here. */
#include "early_map_zone.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ARRAY K(ab60f40)
typedef struct {const mapper_bus*b;early_map_zone_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;const early_map_zone_pauth*pauth;jmp_buf escape;} S;
static void stop(S*s,unsigned code,U pc,U a,U n){s->r->status=code;s->r->stop=pc;
 s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;
 if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);
 s->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;
 if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);
 s->r->writes++;}
static U mrs(S*s,U pc,U word){U v=0;
 if(!s->b||!s->b->action||!s->b->action(s->b->opaque,8,pc,word,&v))stop(s,3,pc,word,0);
 s->r->actions++;return v;}
static U call(S*s,U pc,U target,const U a[8],U mask,U ret){
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(c->arguments,a,sizeof(c->arguments));service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(s->invoke)s->invoke(s->opaque,c,&r);
 if(r.status||!r.returned)stop(s,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static void preempt_exit(S*s,int ticket,U lock){
 U t;
 if(ticket){U b=get(s,K(802f588),lock+2,1);put(s,K(802f590),lock+2,1,b+1);
  t=mrs(s,K(802f594),UINT64_C(0xd538d088));
 }else{put(s,K(802fb90),lock,8,0);t=mrs(s,K(802fb94),UINT64_C(0xd538d088));}
 U pc=ticket?K(802f598):K(802fb98),n=get(s,pc,t+0x1a8,4);
 if(!n){U a[8]={0};call(s,ticket?K(802f5c0):K(802fbc0),K(8736d80),a,0,pc+4);stop(s,4,pc,pc,0);}
 put(s,ticket?K(802f5a4):K(802fba4),t+0x1a8,4,n-1);
 if(n==1){U cpu=get(s,ticket?K(802f5ac):K(802fbac),t+0x1a0,8);
  U f=get(s,ticket?K(802f5b0):K(802fbb0),cpu+0x44,1);
  if(f&4)stop(s,4,K(815e44c),K(815e44c),0);}
}
static U finish_zone(S*s,U z,U flags,U extra,U t,U security,U phase){
 s->r->zone=z;s->r->thread=t;s->r->phase=phase;
 if(flags&(UINT64_C(1)<<27)){if(phase!=UINT32_MAX){U f=get(s,K(808a8b8),security,2);put(s,K(808a8c0),security,2,f|0x4000);}}
 U f=get(s,K(808a930),z+0x3c,4);put(s,K(808a938),z+0x3c,4,f|UINT32_C(0x80000000));
 if(flags&(UINT64_C(1)<<61)){U high=get(s,K(808a954),security+1,1);put(s,K(808a95c),security,2,high<<8);}
 if(extra){
  U pointer=get(s,K(808a968),extra+0x10,8),target=0;
  if(!s->pauth||!s->pauth->authenticate||!s->pauth->authenticate(s->pauth->opaque,K(808a974),UINT32_C(0xd73f0928),pointer,extra+0x10,&target))
   stop(s,3,K(808a974),UINT64_C(0xd73f0928),0);
  s->r->actions++;
  /* Same algorithms as apfs_pageout/map_entry_zone_readable.c, now using
   * original callback load/store PCs and this caller's actual zone. */
  if(target==K(80cc070)){
   U n=get(s,K(80cc078),K(7a65240),4);
   put(s,K(80cc088),z+0xb0,4,((uint32_t)(n<<5)+32)&0xffe0);
  }else if(target==K(80cc058)){
   U n=get(s,K(80cc05c),z+0x34,2);
   put(s,K(80cc068),z+0xb0,4,n?0x4000/(uint32_t)n:0);
  }else{U a[8]={extra,z};call(s,K(808a974),target,a,3,K(808a978));}
 }
 f=get(s,K(808a978),security,2);
 if((f&0x300)==0x200){put(s,K(808a994),security,2,(f&0xffffff00)|0x806);}
 U pre=get(s,K(808a9bc),t+0x1a8,4);put(s,K(808a9c4),t+0x1a8,4,pre+1);
 if(s->profile!=VM_EARLY_MAP_SERIAL_SINGLE_PE)stop(s,3,K(808a9cc),UINT64_C(0xb8a80268),4);
 U ticket=get(s,K(808a9cc),z+0x80,4);put(s,K(808a9cc),z+0x80,4,ticket+0x1000000);
 if((uint8_t)(ticket>>16)!=(uint8_t)(ticket>>24))stop(s,4,K(808aa9c),K(808aa9c),0);
 put(s,K(808a9e0),z,8,z);s->r->published|=z==ARRAY+15*0xc0;
 preempt_exit(s,1,z+0x80);return z;
}
static U zone(S*s,U name,U size,U flags,U id,U extra){
 if(size>0x8000)stop(s,4,K(808aab0),K(808aab0),0);
 U rounded=(size+7)&~UINT64_C(7);if(!rounded)rounded=8;
 if(size<16)flags|=UINT64_C(0xc000000000000000);
 U t=mrs(s,K(808a34c),UINT64_C(0xd538d094));s->r->thread=t;
 U pre=get(s,K(808a350),t+0x1a8,4);put(s,K(808a358),t+0x1a8,4,pre+1);
 U lock=get(s,K(808a364),K(abe4398),8);
 if(lock)stop(s,4,K(808a458),K(808a458),0);
 if(s->profile!=VM_EARLY_MAP_SERIAL_SINGLE_PE)stop(s,3,K(808a36c),UINT64_C(0xc8e97d14),8);
 lock=get(s,K(808a36c),K(abe4398),8);put(s,K(808a36c),K(abe4398),8,lock?lock:t);
 if(lock)stop(s,4,K(808a45c),K(808a45c),0);
 U n=get(s,K(808a37c),K(ab60f06),2);
 if(n<38){
  for(U j=n;j<38;j++){
   U z=ARRAY+j*0xc0;put(s,K(808a498),z+0x84,4,UINT32_MAX);
   U f=get(s,K(808a49c),z+0x3c,4);put(s,K(808a4a4),z+0x3c,4,f|0x400);
   put(s,K(808a4a8),z+0x80,4,0x144);put(s,K(808a4ac),z+0x60,4,0x144);
   put(s,K(808a4b0),z+0x50,8,0);put(s,K(808a4b4),z+0x48,8,0);put(s,K(808a4b8),z+0x58,8,z+0x50);
  }
  n=38;put(s,K(808a4dc),K(ab60f06),2,n);
 }
 s->r->count=n;
 if(id>=38||id==UINT16_MAX)stop(s,4,K(808a398),K(808a398),0);
 if(flags&UINT64_C(0x80000000))stop(s,4,K(808aaf0),K(808aaf0),0);
 U z=ARRAY+id*0xc0;s->r->zone=z;
 if(get(s,K(808a3b4),z,8))stop(s,4,K(808ab10),K(808ab10),0);
 U used=get(s,K(808a640),K(abe4490),2);put(s,K(808a648),K(abe4490),2,used+1);s->r->used=(uint16_t)(used+1);
 preempt_exit(s,0,K(abe4398));
 if(get(s,K(808a658),z,8))return z;
 U phase=get(s,K(808a664),K(7a92e04),4);s->r->phase=phase;
 if(phase==UINT32_MAX){U a[8]={name};call(s,K(808a678),K(7fc68c0),a,1,K(808a67c));stop(s,4,K(808a67c),K(808a67c),0);}
 put(s,K(808a6b0),z+0x10,8,name);
 U permanent=get(s,K(808a6b8),ARRAY+2*0xc0,8),stats;
 if(permanent){U a[8]={ARRAY+2*0xc0,32,7};stats=call(s,K(808a6d0),K(8085140),a,7,K(808a6d4));}
 else{
  U delta=z-ARRAY;if(delta>>7>=0x40b)stop(s,4,K(808ac54),K(808ac54),0);
  U offset=((delta*UINT64_C(0x1555556))>>27)&UINT64_C(0x1fffffffe0);
  U cpu=get(s,K(808aa8c),t+0x1a0,8);U ordinal=get(s,K(808aa90),cpu,2);
  stats=K(ac167b8)+offset-(U)(int64_t)(int16_t)ordinal*0x4000;
 }
 s->r->stats=stats;put(s,K(808a6e0),z+8,8,stats);
 /* This target VM-map family has exact VM/NOENCRYPT flags, not an arbitrary
  * flag-to-success policy. Other configuration algorithms stay strict. */
 if(flags!=UINT64_C(0x2000000008000000)&&flags!=UINT64_C(0x8000000))stop(s,4,K(808a6e4),K(808a6e4),0);
 U granule=0x4000;
 if(rounded&0x3ff8){U residue=granule%rounded;
  if(residue){U frag=residue*100/0x4000,next=(0x8000%rounded)*100/0x8000;
   if(next<frag)granule=0x8000;
   if(rounded>0x1000)stop(s,4,K(808a740),K(808a740),0);
  }
 }
 put(s,K(808a7e4),z+0x34,2,rounded);put(s,K(808a7ec),z+0x38,2,granule>>14);
 U magic=UINT32_MAX/rounded+1;put(s,K(808a7fc),z+0x28,8,magic);put(s,K(808a808),z+0x30,4,magic);
 put(s,K(808a818),z+0x3a,2,granule/rounded);put(s,K(808a820),z+0x36,2,granule%rounded);
 phase=get(s,K(808a8a8),K(7a92e04),4);
 return finish_zone(s,z,flags,extra,t,K(79d69a8)+id*4,phase);
}
static void uncached(S*s,U z,U stats,U flags,U ret){
 s->r->zone=z;s->r->stats=stats;
 if(s->profile!=VM_EARLY_MAP_SERIAL_SINGLE_PE)stop(s,3,K(808959c),UINT64_C(0xb8a802e8),4);
 U ticket=get(s,K(808959c),z+0x80,4);put(s,K(808959c),z+0x80,4,ticket+0x1000000);
 if((uint8_t)(ticket>>16)!=(uint8_t)(ticket>>24))stop(s,4,K(808991c),K(808991c),0);
 U t=mrs(s,K(80895b4),UINT64_C(0xd538d096));s->r->thread=t;
 U cpu=get(s,K(80895b8),t+0x1a0,8);(void)get(s,K(80895bc),cpu,2);
 U free=get(s,K(80895c8),z+0xa8,4),wired=get(s,K(80895cc),z+0xb0,4);
 if(free>(wired>>1))stop(s,4,K(80895dc),K(80895dc),0);
 if((flags&1)||free)stop(s,4,K(8089988),K(8089988),0);
 U args[8]={z,(uint32_t)flags};call(s,K(8089970),K(808534c),args,3,K(8089974));
 (void)ret;stop(s,4,K(8089974),K(8089974),0);
}
typedef struct {S*s;early_map_zone_result nested;unsigned used;} AllocatorBridge;
static int allocator_next(void*opaque,const service_table_call*c,service_table_callee_result*out){
 AllocatorBridge*h=opaque;S*s=h->s;
 if(c->target!=K(8089564)){
  if(s->invoke)return s->invoke(s->opaque,c,out);
  *out=(service_table_callee_result){.status=4,.stop=c->target,.missing=c->target};return 0;
 }
 U x[31]={0};memcpy(x,c->arguments,sizeof(c->arguments));x[30]=c->return_pc;h->used=1;
 vm_early_map_zone_reference(s->b,c->target,x,0,c->return_pc,s->profile,s->invoke,s->opaque,&h->nested);
 early_map_zone_result*r=&h->nested;s->r->reads+=r->reads;s->r->writes+=r->writes;s->r->actions+=r->actions;
 *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,.width=r->width,.status=r->status,.returned=r->returned};
 return !r->status&&r->returned;
}
int vm_early_map_zone_pauth_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,
 const early_map_zone_pauth*pauth,unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_zone_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));S s={.b=b,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque,.pauth=pauth};
 if(setjmp(s.escape))return(int)out->status;
 (void)sp;if(!x)stop(&s,4,entry,entry,0);
 if(entry==K(8730d08)){put(&s,K(8730d08),x[20]+0xe04,4,x[19]);out->phase=(uint32_t)x[19];}
 else if(entry==K(8735094)){
  zone(&s,K(70559c3),0xd0,UINT64_C(0x2000000008000000),15,0);
  zone(&s,K(70559c8),0x50,UINT64_C(0x2000000008000000),16,K(79d6758));
  stop(&s,4,K(87350ec),K(87350ec),0);
 }else if(entry==K(808a2f8))out->value=zone(&s,x[0],x[1],x[2],x[3],x[4]);
 else if(entry==K(808a8b8)){
  if(x[25]!=UINT64_C(0x2000000008000000)&&x[25]!=UINT64_C(0x8000000))stop(&s,4,entry,entry,0);
  out->value=finish_zone(&s,x[22],x[25],x[21],x[20],x[23],(uint32_t)x[8]);
 }
 else if(entry==K(80d4ed8)){
  U z=get(&s,K(80d4f08),K(ab61a80),8),stats=get(&s,K(80d4f08),K(ab61a88),8);
  out->zone=z;out->stats=stats;U a[8]={z,stats,0x8004};
  iomalloc_allocator_result allocated;AllocatorBridge bridge={.s=&s};
  iomalloc_allocator_reference(b,K(8088eb0),a,K(80d4f14),allocator_next,&bridge,&allocated);
  out->reads+=allocated.reads;out->writes+=allocated.writes;out->actions+=allocated.actions;
  out->pending=bridge.used?bridge.nested.pending:allocated.pending;out->thread=allocated.thread;
  if(allocated.status||!allocated.returned)stop(&s,allocated.status?allocated.status:4,allocated.stop,allocated.missing,allocated.width);
  stop(&s,4,K(80d4f14),K(80d4f14),0);
 }else if(entry==K(8089564))uncached(&s,x[0],x[1],x[2],ret);
 else stop(&s,4,entry,entry,0);
 out->returned=1;out->stop=ret;return 0;
}
int vm_early_map_zone_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,
 unsigned profile,service_table_invoke_fn invoke,void*opaque,early_map_zone_result*out){
 return vm_early_map_zone_pauth_reference(b,entry,x,sp,ret,NULL,profile,invoke,opaque,out);
}
