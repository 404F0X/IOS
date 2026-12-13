/* Original21G93 pmap_bootstrap ASID bitmap initialization and first CPU
 * feature-input boundary. Public SPTM pmap.c1667 onward, exact KC effects. */
#include "pmap_bootstrap_asid.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_bootstrap_asid_result*r;U x[31],sp,nzcv,q[64];jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);h->r->writes++;}
static void cmp(H*h,U a,U b,unsigned bits){U m=bits==32?UINT32_MAX:UINT64_MAX,s=UINT64_C(1)<<(bits-1);a&=m;b&=m;U v=(a-b)&m;h->nzcv=(v&s?8:0)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v)&s)?1:0);}
static void bitmap_word(H*h,U pc,U a,U v){wr(h,pc,a,v);h->r->initialized_words++;}
static void qpair(H*h,U pc,U a,unsigned bitmap){for(unsigned j=0;j<4;j++){if(bitmap)bitmap_word(h,pc,a+8*j,h->q[j&1]);else wr(h,pc,a+8*j,h->q[j&1]);}}
static void run(H*h){
 U*x=h->x;x[9]=rd(h,K(8141c88),x[22]+0x7d0,8);h->r->bitmap=x[9];x[8]=rd(h,K(8141c8c),x[24]+0x7b4,4);h->r->asid_count=x[8];h->r->count_known=1;
 x[11]=(uint32_t)(x[8]-1);cmp(h,x[11],0x40,32);
 if(x[11]<0x40)x[10]=0;
 else{
  x[10]=(uint32_t)x[11]>>6;cmp(h,x[11],0x200,32);
  if(x[11]<0x200)x[11]=0;
  else{
   x[11]=x[10]&UINT64_C(0x3fffff8);x[12]=x[9]+0x20;h->q[0]=h->q[1]=UINT64_MAX;x[13]=x[11];
   do{qpair(h,K(8141cc8),x[12]-0x20,1);qpair(h,K(8141ccc),x[12],1);x[12]+=0x40;U old=x[13];x[13]-=8;cmp(h,old,8,64);}while(x[13]);
   cmp(h,x[11],x[10],64);if(x[11]==x[10])goto partial;
  }
  x[12]=x[10]-x[11];x[11]=x[9]+x[11]*8;x[13]=UINT64_MAX;
  do{bitmap_word(h,K(8141cec),x[11],x[13]);x[11]+=8;U old=x[12];x[12]--;cmp(h,old,1,64);}while(x[12]);
 }
 partial:x[11]=(uint32_t)((uint32_t)x[10]<<6);cmp(h,x[8],x[11],32);
 if(x[8]>x[11]){
  x[11]=(uint32_t)(x[8]-x[11]);x[12]=UINT64_MAX;x[13]=x[12]<<(x[11]&63);cmp(h,x[11],0x3f,32);x[11]=x[11]>0x3f?x[12]:~x[13];bitmap_word(h,K(8141d18),x[9]+(U)(uint32_t)x[10]*8,x[11]);
 }else if(!x[8])goto locks;
 x[9]=0;x[10]=0;
 do{x[11]=rd(h,K(8141d2c),x[22]+0x7d0,8);x[12]=rd(h,K(8141d30),x[11]+x[9],8);x[12]&=~UINT64_C(1);wr(h,K(8141d38),x[11]+x[9],x[12]);h->r->reserved_bits_cleared++;x[10]+=0x10000;x[9]+=0x2000;cmp(h,x[10],x[8],64);}while(x[10]<x[8]);
 locks:x[8]=K(ab819b8);x[9]=0x11;wr(h,K(8141d58),x[8]+8,x[9]);wr(h,K(8141d5c),x[8],0);x[8]=K(abea810);h->q[0]=h->q[1]=UINT64_MAX;qpair(h,K(8141d6c),x[8],0);
 h->r->cpu_word=UINT64_C(0xd5380728);U value=0;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,K(8141d70),h->r->cpu_word,&value))stop(h,3,K(8141d70),h->r->cpu_word,0);
 h->r->actions++;x[8]=value;stop(h,3,K(8141d74),UINT64_C(0xf2580d1f),0);
}
int vm_pmap_bootstrap_asid_reference(const mapper_bus*b,U entry,const U input[31],U sp,const U q[64],U nzcv,unsigned profile,pmap_bootstrap_asid_result*r,pmap_steal_mapping_state*f){
 if(!r){return 4;}memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.nzcv=nzcv};if(input)memcpy(h.x,input,sizeof(h.x));if(q)memcpy(h.q,q,sizeof(h.q));
 if(!setjmp(h.fault)){if(!input||!q||entry!=K(8141c88))stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,profile,0);run(&h);}
 if(f){memset(f,0,sizeof(*f));memcpy(f->x,h.x,sizeof(h.x));memcpy(f->q,h.q,sizeof(h.q));f->known_mask=UINT64_C(0x7fffffff);f->sp=h.sp;f->nzcv=h.nzcv;f->sp_known=f->nzcv_known=f->q_known=1;}return(int)r->status;
}
