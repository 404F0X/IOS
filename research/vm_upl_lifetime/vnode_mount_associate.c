/* Actual 21G93 insmntque81A03E8. All persistent Bus operations retain
 * their instruction PC. Software PAuth-inactive/LSE/return profiles are
 * explicit; unsupported services preserve the actual callee boundary. */
#include "vnode_mount_associate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_vnode_mount_associate_result*r;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf j;
 U sp,ret,vp,mp,thread,value;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))stop(h,3,pc,word,0);h->r->actions++;h->r->thread=v;return v;}
static U auth(H*h,U pc,U word,U v){if(!(h->profile&2))stop(h,3,pc,word,8);return v;}
static U cas(H*h,U pc,U word,U a,U expected,U desired,unsigned n){if(!(h->profile&1))stop(h,3,pc,word,0);U old=rd(h,pc,a,n);wr(h,pc,a,n,old==expected?desired:old);return old;}
static U call(H*h,U pc,U target,U ret,const U a[8],unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));h->r->calls++;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&v):0;
 if(!ok||v.status||!v.returned)stop(h,v.status?v.status:4,v.stop?v.stop:target,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static U direct(H*h,U pc,U target,U a0,U a1,U a2,unsigned mask){U a[8]={a0,a1,a2};return call(h,pc,target,pc+4,a,mask);}
static void unlock(H*h,U lock,U thread,U observed,U ret){
 vm_page_release_result r;vm_page_release_unlock_reference(h->b,lock,thread,observed,ret,h->profile&1,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}
}
/* Queue macros' panic arguments escape through the original stack pointer. */
static void panic_queue(H*h,U head,U line){
 wr(h,K(81a0724),h->sp+0x10,8,K(7062192));wr(h,K(81a0724),h->sp+0x18,8,line);
 wr(h,K(81a0728),h->sp,8,head);wr(h,K(81a0728),h->sp+8,8,line);
 (void)direct(h,K(81a0734),K(872d078),K(7096ebf),h->mp,0,1);stop(h,4,K(81a0738),K(81a0738),0);
}
static void panic_flag(H*h,unsigned removing){
 U pc=removing?K(81a0774):K(81a0790),line=removing?0x801:0x82a;
 wr(h,pc,h->sp,8,K(7062192));wr(h,pc,h->sp+8,8,line);
 (void)direct(h,removing?K(81a0780):K(81a079c),K(872d078),removing?K(7062b86):K(7062bd3),h->mp,0,1);
 stop(h,4,pc+16,pc+16,0);
}
static U acquire(H*h,U mp,unsigned removing){
 U th=mrs(h,removing?K(81a04d8):K(81a0458),removing?UINT64_C(0xd538d096):UINT64_C(0xd538d088));
 U token=rd(h,removing?K(81a04dc):K(81a045c),th+0x4a0,4),depth=rd(h,removing?K(81a04e0):K(81a0460),th+0x1a8,4);
 wr(h,removing?K(81a04e8):K(81a0468),th+0x1a8,4,depth+1);
 U old=cas(h,removing?K(81a04f4):K(81a0474),removing?UINT64_C(0xc8e97d48):UINT64_C(0xc8e97d6a),mp+0x20,0,token|UINT64_C(0x30000000),8);
 if(old)(void)direct(h,removing?K(81a06bc):K(81a06e8),K(802bd98),mp+0x18,th,1,7);
 return th;
}
static void remove_old(H*h,U mp){
 U vp=h->vp,flags=rd(h,K(81a04bc),vp+0x58,2);if(!(flags&0x4000))panic_flag(h,1);
 wr(h,K(81a04d0),vp+0x58,2,flags&~UINT64_C(0x4000));U th=acquire(h,mp,1);
 U count=(uint32_t)(rd(h,K(81a0500),mp+0x10,4)-1);wr(h,K(81a0508),mp+0x10,4,count);
 if(!count&&(rd(h,K(81a0514),mp+0x7c,1)&8))(void)direct(h,K(81a0524),K(8047c54),mp+0x7c,0,0,7);
 U next=rd(h,K(81a0528),vp+0x20,8),prev=0;
 if(next){prev=rd(h,K(81a0530),vp+0x28,8);wr(h,K(81a0534),next+0x28,8,prev);}
 else {
  const U heads[3]={0x40,0x60,0x50};const U pcs[3]={K(81a05ac),K(81a05c0),K(81a05d4)};
  for(unsigned i=0;i<3;i++){
   U tail=rd(h,pcs[i],mp+heads[i]+8,8),p=rd(h,pcs[i]+4,tail+8,8),last=rd(h,pcs[i]+8,p,8);
   if(last!=vp)continue;
   U pc=i==0?K(81a0680):i==1?K(81a0698):K(81a05e8);
   prev=rd(h,pc,vp+0x28,8);last=rd(h,pc+4,prev,8);
   if(last!=vp){
    U line=i==0?0x80b:i==1?0x80d:0x80f;
    wr(h,K(81a0754),h->sp+0x10,8,K(7062192));wr(h,K(81a0754),h->sp+0x18,8,line);
    wr(h,K(81a0758),h->sp,8,vp);wr(h,K(81a0758),h->sp+8,8,line);
    (void)direct(h,K(81a0764),K(872d078),K(709c7a8),h->mp,0,1);stop(h,4,K(81a0768),K(81a0768),0);
   }
   wr(h,pc+16,mp+heads[i]+8,8,prev);break;
  }
 }
 if(next||prev){next=rd(h,K(81a0538),vp+0x20,8);prev=rd(h,K(81a0538),vp+0x28,8);wr(h,K(81a053c),prev,8,next);}
 wr(h,K(81a0540),vp+0x20,8,0);wr(h,K(81a0540),vp+0x28,8,0);
 U token=rd(h,K(81a0544),th+0x4a0,4),old=cas(h,K(81a0550),UINT64_C(0x88a2fd3f),mp+0x20,token,0,4);
 if(old!=token)unlock(h,mp+0x18,th,old,K(81a06d0));
 U a[8]={vp,0};h->value=call(h,K(81a0578),K(819e1b4),h->ret,a,3);
}
static void run(H*h,const U x[31]){
 U vp=h->vp,mp=h->mp;h->value=vp;
 /* Callee-saved spills are private until a panic explicitly exports SP. */
 wr(h,K(81a03f0),h->sp+0x40,8,x[22]);wr(h,K(81a03f0),h->sp+0x48,8,x[21]);
 wr(h,K(81a03f4),h->sp+0x50,8,x[20]);wr(h,K(81a03f4),h->sp+0x58,8,x[19]);
 wr(h,K(81a03f8),h->sp+0x60,8,x[29]);wr(h,K(81a03f8),h->sp+0x68,8,x[30]);
 U old=rd(h,K(81a0408),vp+0xd8,8);h->r->old_mount=old;
 if(old){old=auth(h,K(81a0418),UINT64_C(0xdac11a30),old);h->r->old_mount=old;if(old&&old!=K(abeca18)){remove_old(h,old);return;}}
 if(!mp){wr(h,K(81a057c),vp+0xd8,8,0);return;}
 U signed_mp=auth(h,K(81a0444),UINT64_C(0xdac10a11),mp);wr(h,K(81a0448),vp+0xd8,8,signed_mp);if(!signed_mp)return;
 U th=acquire(h,mp,0),next=rd(h,K(81a0484),vp+0x20,8);
 if(next&&rd(h,K(81a048c),vp+0x28,8)){
  wr(h,K(81a07ec),h->sp,8,K(7062192));wr(h,K(81a07ec),h->sp+8,8,0x822);
  (void)direct(h,K(81a07f8),K(872d078),K(7062bb3),mp,0,1);stop(h,4,K(81a07fc),K(81a07fc),0);
 }
 unsigned newer=(rd(h,K(81a0494),mp+0x7c,1)&0x10)!=0;U head=mp+(newer?0x60:0x40);h->r->queue=head;
 next=rd(h,newer?K(81a0588):K(81a04a0),head,8);
 if(next){
  U previous=rd(h,newer?K(81a0590):K(81a04a8),next+0x28,8);
  if(previous!=head)panic_queue(h,head,newer?0x825:0x827);
  wr(h,K(81a059c),vp+0x20,8,next);next=rd(h,K(81a05a0),head,8);wr(h,K(81a0614),next+0x28,8,vp+0x20);
 }else{wr(h,newer?K(81a060c):K(81a0600),vp+0x20,8,0);wr(h,K(81a0614),head+8,8,vp+0x20);}
 wr(h,K(81a0618),head,8,vp);wr(h,K(81a061c),vp+0x28,8,head);
 U flags=rd(h,K(81a0620),vp+0x58,2);if(flags&0x4000)panic_flag(h,0);
 if(!(h->profile&1))stop(h,3,K(81a0630),UINT64_C(0xb82b014a),4);
 U holds=rd(h,K(81a0630),vp+0xb4,4);wr(h,K(81a0630),vp+0xb4,4,holds+1);
 if(holds==UINT64_C(0x7fffffff)){
  U type=rd(h,K(81a07a0),vp+0x72,2),tag=rd(h,K(81a07a4),vp+0x70,2),vid=rd(h,K(81a07a8),vp+0x54,4);
  wr(h,K(81a07b8),h->sp+0x30,8,K(7062192));wr(h,K(81a07b8),h->sp+0x38,8,0x17c0);
  wr(h,K(81a07bc),h->sp+0x20,8,tag);wr(h,K(81a07bc),h->sp+0x28,8,vid);
  wr(h,K(81a07cc),h->sp+0x10,8,holds);wr(h,K(81a07cc),h->sp+0x18,8,type);
  wr(h,K(81a07d8),h->sp,8,K(7062616));wr(h,K(81a07d8),h->sp+8,8,vp);
  (void)direct(h,K(81a07dc),K(872d078),K(70625c2),mp,0,1);stop(h,4,K(81a07e0),K(81a07e0),0);
 }
 wr(h,K(81a0644),vp+0x58,2,flags|0x4000);U count=rd(h,K(81a0648),mp+0x10,4);wr(h,K(81a0650),mp+0x10,4,count+1);
 U token=rd(h,K(81a0654),th+0x4a0,4);old=cas(h,K(81a0660),UINT64_C(0x88a2fd5f),mp+0x20,token,0,4);
 if(old!=token){unlock(h,mp+0x18,th,old,h->ret);h->value=mp+0x18;}
}
int vfs_vnode_mount_associate_reference(const mapper_bus*b,const U x[31],U sp,U ret,unsigned profile,
 service_table_invoke_fn invoke,void*opaque,vfs_vnode_mount_associate_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));r->sp=sp-0x70;r->vnode=x[0];r->mount=x[1];
 H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.sp=sp-0x70,.ret=ret,.vp=x[0],.mp=x[1]};
 if(setjmp(h.j))return(int)r->status;
 if(!(profile&4))stop(&h,3,K(81a03e8),UINT64_C(0xd503237f),0);
 run(&h,x);r->value=h.value;r->stop=ret;r->returned=1;return 0;
}

