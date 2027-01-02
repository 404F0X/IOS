/* Public XNU10063.141.1 bsd/vm/vnode_pager.c vnode_pageout; target21G93
 *84FBD4C..84FC60C supplies every offset, callsite, width and ordering below.
 * No normalized vnode/UPL host struct and no precomputed callee result. */
#include "vnode_pageout_bus.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_vnode_pageout_bus_result*r;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf j;
 U x[31],sp,ret;} H;
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))stop(h,3,pc,word,0);h->r->actions++;return v;}
static U cas(H*h,U pc,U word,U a,U expected,U desired,unsigned n){if(!(h->profile&VFS_PAGEOUT_SERIALIZED_LSE))stop(h,3,pc,word,n);U old=rd(h,pc,a,n);wr(h,pc,a,n,old==expected?desired:old);return old;}
static U auth(H*h,U pc,U word,U p){if(!(h->profile&VFS_PAGEOUT_PAUTH_INACTIVE))stop(h,3,pc,word,8);return p;}
static U call(H*h,U pc,U target,const U a[8],unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=pc+4};memcpy(c->arguments,a,8*sizeof(U));h->r->calls++;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};
 int ok=h->invoke?h->invoke(h->opaque,c,&v):0;
 if(!ok||v.status||!v.returned)stop(h,v.status?v.status:4,v.stop?v.stop:target,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static U direct(H*h,U pc,U target,U a0,U a1,U a2,U a3,U a4,U a5,U a6,unsigned mask){U a[8]={a0,a1,a2,a3,a4,a5,a6,0};return call(h,pc,target,a,mask);}
static U reference(H*h,U entry,U vnode,U ret){
 vfs_vnode_reference_result r;vfs_vnode_reference(h->b,entry,vnode,ret,(h->profile&1),h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 return r.value;
}
static void unlock(H*h,U vnode,U thread,U observed,U ret){
 vm_page_release_result r;vm_page_release_unlock_reference(h->b,vnode,thread,observed,ret,h->profile&1,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}
}
/* STP Q0,Q0 is four ordered64-bit beats, retaining its instruction PC. */
static void z32(H*h,U pc,U a){for(unsigned i=0;i<4;i++)wr(h,pc,a+8*i,8,0);}
static void trace(H*h,U pc,U code,U a1,U a2){(void)direct(h,pc,K(84197d8),code,a1,a2,0,0,0,0,31);}
/* Inlined VNOP_PAGEOUT argument construction and authenticated v_op lookup. */
static U pageout(H*h,unsigned kind,U upl,U bytes){
 U*x=h->x,s=h->sp;unsigned p=kind==0?0x84fbe28:kind==1?0x84fc254:0x84fc420;
 U pc=K(0)+p,record=s+0x58;
 if(kind<2)z32(h,pc+4,s+0x70);else{U z=rd(h,K(84fc41c),s+0x10,8);z32(h,K(84fc424),z);}
 U st=kind==0?K(84fbe38):kind==1?K(84fc264):K(84fc430);
 wr(h,st,record,8,K(ab316e8));wr(h,st,record+8,8,x[20]);
 if(kind==2)upl=rd(h,K(84fc434),s+0x18,8);
 U shift=kind==2?4:0;
 wr(h,st+4+shift,record+0x10,8,upl);wr(h,st+8+shift,record+0x18,4,x[22]);
 wr(h,st+12+shift,record+0x20,8,x[23]);wr(h,st+12+shift,record+0x28,8,bytes);
 wr(h,st+16+shift,record+0x30,4,x[21]);wr(h,st+20+shift,record+0x38,8,x[25]);
 U v=rd(h,st+24+shift,x[20]+0xd0,8);
 U slot=(U)(int64_t)(int32_t)rd(h,st+32+shift,K(ab316e8),4);
 U target=rd(h,st+36+shift,v+slot*8,8),cp=st+48+shift;
 target=auth(h,cp,UINT64_C(0xd73f0911),target);h->r->argument_record=record;
 return direct(h,cp,target,record,0,0,0,0,0,0,1);
}
static void abort_range(H*h,U pc,U upl,U off,U bytes){
 wr(h,pc-24,h->sp+0x58,4,0);
 (void)direct(h,pc,K(80ffd54),upl,off,bytes,0x28,h->sp+0x58,0,0,31);
 U empty=rd(h,pc+4,h->sp+0x58,4);
 if(empty)(void)direct(h,pc+16,K(80f96a8),upl,0,0,0,0,0,0,1);
}
static void run(H*h){
 U*x=h->x,s=h->sp;U a=0,b=0,c=0,old=0,list=0;
 x[19]=x[6];x[21]=x[5];x[27]=x[4];x[23]=x[3];x[22]=x[2];x[28]=x[1];x[20]=x[0];
 h->r->vnode=x[20];h->r->upl=x[28];
 wr(h,K(84fbd8c),s+0x40,8,0);wr(h,K(84fbd8c),s+0x48,8,x[28]);
 x[25]=reference(h,K(8090af4),0,K(84fbd94));h->r->context=x[25];
 x[24]=mrs(h,K(84fbd9c),UINT64_C(0xd538d098));h->r->thread=x[24];
 a=rd(h,K(84fbda0),x[24]+0x4a0,4);b=rd(h,K(84fbda4),x[24]+0x1a8,4);
 wr(h,K(84fbdac),x[24]+0x1a8,4,b+1);x[26]=x[20]+8;
 old=cas(h,K(84fbdb8),UINT64_C(0xc8e87f49),x[26],0,a|UINT64_C(0x30000000),8);
 if(old)(void)direct(h,K(84fc5ac),K(802bd98),x[20],x[24],1,0,0,0,0,7);
 a=rd(h,K(84fbdc4),x[20]+0x64,4);wr(h,K(84fbdcc),x[20]+0x64,4,a+1);
 a=rd(h,K(84fbdd0),x[24]+0x4a0,4);old=cas(h,K(84fbdd8),UINT64_C(0x88a2ff5f),x[26],a,0,4);
 if(old!=a)unlock(h,x[20],x[24],old,K(84fc5c0));
 if((int32_t)x[27]<1)goto invalid_size;
 if(rd(h,K(84fbdec),x[20]+0x70,2)!=1)goto invalid_ubc;
 x[8]=x[20]+0x78;a=rd(h,K(84fbdfc),x[8],8);if(!a)goto invalid_ubc;
 a=auth(h,K(84fbe0c),UINT64_C(0xdac11a30),a);if(!a)goto invalid_ubc;
 if(x[21]&8)goto vnode_pager;
 x[27]=(uint32_t)x[27];if(rd(h,K(84fbe20),K(aba4430),1)&1)trace(h,K(84fc5e4),0x01300005,x[27],1);
 x[24]=(uint32_t)pageout(h,0,x[28],x[27]);
 if(x[24])x[26]=2;else{(void)direct(h,K(84fbf14),K(81ad4d0),x[20],2,0,0,0,0,0,3);x[26]=0;}
 if(rd(h,K(84fbf20),K(aba4430),1)&1)trace(h,K(84fbf44),0x01300006,x[27],1);
 goto out;
invalid_ubc:
 x[24]=22;x[26]=2;
 if(!(x[21]&2)&&x[28]){
  abort_range(h,K(84fbea4),x[28],x[22],x[27]);
 }
invalid_size:x[24]=22;x[26]=2;goto out;
vnode_pager:
 wr(h,K(84fbef4),s+0x38,8,x[8]);
 if(!x[28])goto no_upl;
 a=rd(h,K(84fbefc),x[28]+0x40,8);
 x[10]=a?rd(h,K(84fbf04),a+0x28,8):x[28]+0x90;
 wr(h,K(84fbf70),s+0x40,8,x[10]);
pages_index:
 x[8]=(uint32_t)x[22]>>14;x[9]=(uint32_t)(x[22]+x[27])>>14;
 x[10]+=x[9]*8-8;
trim:
 if((int64_t)x[9]<=(int64_t)x[8])goto trimmed;
 a=rd(h,K(84fbf90),x[10],4);
 if(a){x[9]=(uint32_t)(x[9]-1);goto trimmed;}
 x[9]--;x[10]-=8;
 if(x[9]!=x[8])goto trim;
 if(!(x[21]&2)){
  x[21]=rd(h,K(84fbfac),s+0x48,8);
  abort_range(h,K(84fbfc8),x[21],x[22],x[27]);
 }
 goto empty;
trimmed:
 x[10]=(uint32_t)(x[9]-x[8]+1);
 if(!x[20])goto deleted;
 if(rd(h,K(84fbff0),x[20]+0x70,2)!=1)goto deleted;
 a=rd(h,K(84fbffc),s+0x38,8);b=rd(h,K(84fc000),a,8);if(!b)goto deleted;
 (void)rd(h,K(84fc008),s+0x38,8);b=auth(h,K(84fc014),UINT64_C(0xdac11a30),b);if(!b)goto deleted;
 if(!rd(h,K(84fc01c),b+0x20,8))goto deleted;
 if(!(uint32_t)x[10])goto empty;
 x[24]=x[26]=0;x[27]=(uint32_t)(x[10]<<14);
 a=rd(h,K(84fc034),s+0x48,8);wr(h,K(84fc040),s+0x10,8,s+0x70);wr(h,K(84fc040),s+0x18,8,a);
 wr(h,K(84fc048),s+8,8,a+0x90);wr(h,K(84fc058),s+4,4,0x01300006);goto scan;
deleted:
 if(!(uint32_t)x[10])goto empty;
 x[24]=x[26]=0;x[25]=rd(h,K(84fc06c),s+0x48,8);wr(h,K(84fc074),s+0x30,8,x[25]+0x90);
 x[28]=(uint32_t)((uint32_t)(x[8]<<14)-(uint32_t)(x[9]<<14)-0x4000);
deleted_loop:
 if(rd(h,K(84fc0a4),x[20]+0x72,2)==2){
  a=rd(h,K(84fc0b4),K(ab82298),8);
  if(a){a=auth(h,K(84fc0c8),UINT64_C(0xd73f0911),a);x[27]=(uint32_t)direct(h,K(84fc0c8),a,x[20],x[23],0,0,0,0,0,3);if(x[27])goto deleted_error;}
 }else{
  wr(h,K(84fc120),s+0x50,8,UINT64_MAX);x[1]=UINT64_MAX;
  if(rd(h,K(84fc124),x[20]+0x70,2)==1){
   a=rd(h,K(84fc130),s+0x38,8);b=rd(h,K(84fc134),a,8);
   if(b){b=auth(h,K(84fc144),UINT64_C(0xdac11a30),b);
    if(b){wr(h,K(84fc154),s+0x58,8,K(ab317a8));wr(h,K(84fc154),s+0x60,8,x[20]);wr(h,K(84fc15c),s+0x68,8,x[23]);wr(h,K(84fc15c),s+0x70,8,s+0x50);
     a=rd(h,K(84fc160),x[20]+0xd0,8);b=(U)(int64_t)(int32_t)rd(h,K(84fc168),K(ab317a8),4);a=rd(h,K(84fc16c),a+b*8,8);a=auth(h,K(84fc178),UINT64_C(0xd73f0911),a);
     c=direct(h,K(84fc178),a,s+0x58,0,0,0,0,0,0,1);b=rd(h,K(84fc17c),s+0x50,8);x[1]=(uint32_t)c?UINT64_MAX:b;
    }
   }
  }
  x[27]=(uint32_t)direct(h,K(84fc198),K(81887cc),x[20],x[1],0,0,0,0,0,7);if(x[27])goto deleted_error;
 }
 if(!(x[21]&2)){
  wr(h,K(84fc0d8),s+0x58,4,0);a=rd(h,K(84fc0dc),x[25]+0x40,8);b=rd(h,K(84fc0e0),s+0x30,8);if(a)b=rd(h,K(84fc0e8),a+0x28,8);
  (void)direct(h,K(84fc104),K(80fe5b0),x[25],x[22],0x4000,0x11,b,0x1000,s+0x58,127);
  if(rd(h,K(84fc108),s+0x58,4))(void)direct(h,K(84fc114),K(80f96a8),x[25],0,0,0,0,0,0,1);
 }goto deleted_next;
deleted_error:
 if(!(x[21]&2))abort_range(h,K(84fc1c0),x[25],x[22],0x4000);
 if(!(uint32_t)x[24])x[24]=x[27];
 x[26]=2;
deleted_next:
 x[23]+=0x4000;x[22]=(uint32_t)(x[22]+0x4000);x[28]=(uint32_t)(x[28]+0x4000);if(x[28])goto deleted_loop;goto out;
no_upl:
 a=rd(h,K(84fbf50),x[20]+0xd8,8);if(a)a=auth(h,K(84fbf60),UINT64_C(0xdac11a30),a);
 b=rd(h,K(84fc1e8),a+0x30,8);b=auth(h,K(84fc1f4),UINT64_C(0xdac11a30),b);
 if(rd(h,K(84fc1f8),b+0x41,1)&64){
  x[27]=(uint32_t)x[27];if(rd(h,K(84fc24c),K(aba4430),1)&1)trace(h,K(84fc604),0x01300005,x[27],(U)(int64_t)(int32_t)x[23]);
  x[24]=(uint32_t)pageout(h,1,0,x[27]);
  if(x[24])x[26]=2;else{(void)direct(h,K(84fc2b0),K(81ad4d0),x[20],2,0,0,0,0,0,3);x[26]=0;}
  if(rd(h,K(84fc2b8),K(aba4430),1)&1)trace(h,K(84fbf44),0x01300006,x[27],0);
  goto out;
 }
 a=(x[21]&16)?0x02000020:0x04000020;
 if((uint32_t)direct(h,K(84fc230),K(84af4fc),x[20],x[23],x[27],s+0x48,s+0x40,a,0x14,127))goto invalid_size;
 x[22]=0;x[10]=rd(h,K(84fc23c),s+0x40,8);goto pages_index;
scan:
 a=rd(h,K(84fc308),s+0x40,8);list=a;x[11]=(U)(int64_t)(int32_t)x[8];b=(U)((int64_t)(int32_t)x[8]*8);
 if(!rd(h,K(84fc314),a+b,4))goto skip;
 b=rd(h,K(84fc320),a+x[11]*8+4,1);wr(h,K(84fc324),s+0x30,8,x[11]);
 if(b&4)goto dirty;
 if(rd(h,K(84fc32c),x[20]+0x72,2)==2){
  a=rd(h,K(84fc33c),K(ab82298),8);if(!a)goto clean;
  a=auth(h,K(84fc350),UINT64_C(0xd73f0911),a);x[28]=(uint32_t)direct(h,K(84fc350),a,x[20],x[23],0,0,0,0,0,3);
 }else{
  x[1]=UINT64_MAX;wr(h,K(84fc394),s+0x50,8,UINT64_MAX);
  if(rd(h,K(84fc398),x[20]+0x70,2)==1){
   a=rd(h,K(84fc3a4),s+0x38,8);b=rd(h,K(84fc3a8),a,8);
   if(b){b=auth(h,K(84fc3b8),UINT64_C(0xdac11a30),b);if(b){
    wr(h,K(84fc3c8),s+0x58,8,K(ab317a8));wr(h,K(84fc3c8),s+0x60,8,x[20]);wr(h,K(84fc3d0),s+0x68,8,x[23]);wr(h,K(84fc3d0),s+0x70,8,s+0x50);
    a=rd(h,K(84fc3d4),x[20]+0xd0,8);b=(U)(int64_t)(int32_t)rd(h,K(84fc3dc),K(ab317a8),4);a=rd(h,K(84fc3e0),a+b*8,8);a=auth(h,K(84fc3ec),UINT64_C(0xd73f0911),a);
    c=direct(h,K(84fc3ec),a,s+0x58,0,0,0,0,0,0,1);b=rd(h,K(84fc3f0),s+0x50,8);x[1]=(uint32_t)c?UINT64_MAX:b;
   }}
  }
  x[28]=(uint32_t)direct(h,K(84fc4c0),K(81887cc),x[20],x[1],0,0,0,0,0,7);
 }
 x[11]=rd(h,K(84fc4c8),s+0x30,8);if(!x[28])goto clean;
 if(!(x[21]&2)){
  wr(h,K(84fc4d4),s+0x58,4,0);x[26]=rd(h,K(84fc4dc),s+0x18,8);
  (void)direct(h,K(84fc4f0),K(80ffd54),x[26],x[22],0x4000,0x28,s+0x58,0,0,31);
  if(rd(h,K(84fc4f4),s+0x58,4))(void)direct(h,K(84fc500),K(80f96a8),x[26],0,0,0,0,0,0,1);
  x[11]=rd(h,K(84fc2d8),s+0x30,8);
 }
 if(!(uint32_t)x[24])x[24]=x[28];
 x[26]=2;goto skip;
clean:
 if(!(x[21]&2)){
  wr(h,K(84fc50c),s+0x58,4,0);a=rd(h,K(84fc510),s+0x18,8);a=rd(h,K(84fc514),a+0x40,8);b=rd(h,K(84fc518),s+8,8);if(a)b=rd(h,K(84fc520),a+0x28,8);
  x[28]=rd(h,K(84fc528),s+0x18,8);(void)direct(h,K(84fc540),K(80fe5b0),x[28],x[22],0x4000,0x11,b,0x1000,s+0x58,127);
  if(rd(h,K(84fc544),s+0x58,4))(void)direct(h,K(84fc550),K(80f96a8),x[28],0,0,0,0,0,0,1);
  x[11]=rd(h,K(84fc554),s+0x30,8);
 }goto skip;
dirty:
 a=(uint32_t)(x[27]-0x4000);x[28]=1;
 if(a){b=list+x[11]*8+12;
  for(;;){if(!rd(h,K(84fc36c),b-4,4))break;if(!(rd(h,K(84fc374),b,1)&4))break;x[28]++;b+=8;a=(uint32_t)(a-0x4000);if(!a)break;}}
 wr(h,K(84fc404),s+0x24,4,x[27]);x[9]=(uint32_t)(x[28]<<14);
 a=rd(h,K(84fc410),K(aba4430),1);wr(h,K(84fc414),s+0x28,8,x[9]);
 if(a&1){trace(h,K(84fc574),0x01300005,rd(h,K(84fc568),s+0x28,8),(U)(int64_t)(int32_t)x[23]);x[9]=rd(h,K(84fc578),s+0x28,8);}
 x[27]=(uint32_t)pageout(h,2,0,x[9]);
 if(x[27])x[26]=2;else(void)direct(h,K(84fc480),K(81ad4d0),x[20],2,0,0,0,0,0,3);
 x[9]=rd(h,K(84fc484),s+0x28,8);x[11]=rd(h,K(84fc484),s+0x30,8);
 if(x[27]&&!(uint32_t)x[24])x[24]=x[27];
 if(rd(h,K(84fc49c),K(aba4430),1)&1){a=rd(h,K(84fc580),s+4,4);b=rd(h,K(84fc584),s+0x28,8);trace(h,K(84fc594),a,b,0);x[9]=rd(h,K(84fc598),s+0x28,8);x[11]=rd(h,K(84fc598),s+0x30,8);}
 x[27]=(uint32_t)(rd(h,K(84fc4a4),s+0x24,4)-x[9]);x[8]=x[9];goto advance;
skip:x[27]=(uint32_t)(x[27]-0x4000);x[9]=0x4000;x[28]=1;x[8]=0x4000;
advance:
 x[22]=(uint32_t)(x[8]+x[22]);x[8]=(uint32_t)(x[28]+x[11]);x[23]+=x[9];if((uint32_t)x[27])goto scan;goto out;
empty:x[26]=x[24]=0;
out:
 (void)reference(h,K(81a8f78),x[20],K(84fbec8));
 if(x[19])wr(h,K(84fbecc),x[19],4,x[24]);
 h->r->error=(uint32_t)x[24];h->r->result=(uint32_t)x[26];h->r->value=(uint32_t)x[26];h->r->stop=h->ret;h->r->returned=1;
}
int vfs_vnode_pageout_bus_reference(const mapper_bus*b,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vfs_vnode_pageout_bus_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.sp=sp-0x100,.ret=ret};r->sp=h.sp;
 if(setjmp(h.j))return(int)r->status;
 if(!x)stop(&h,4,K(84fbd4c),0,0);
 if(!(profile&VFS_PAGEOUT_OPAQUE_RETURN))stop(&h,3,K(84fbd4c),UINT64_C(0xd503237f),0);
 memcpy(h.x,x,sizeof(h.x));run(&h);return(int)r->status;
}
