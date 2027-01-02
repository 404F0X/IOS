/* 21G93 SPTM pmap_data.c455 pmap_page_alloc and same-Bus free-page producer.
 * VM algorithms reuse page_grab.c; active frames/PAuth remain explicit here. */
#include "pmap_alloc_page.h"
#include "../vm_upl_lifetime/page_grab.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_alloc_page_result*r;U x[31],sp;
 service_table_invoke_fn invoke;void*opaque;jmp_buf fault;unsigned query_local;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U v,U w){wr(h,pc,a,8,v);wr(h,pc,a+8,8,w);}
static void save(H*h,U pc,U a,unsigned i,unsigned j){pair(h,pc,a,h->x[i],h->x[j]);}
static void restore(H*h,U pc,U a,unsigned i,unsigned j){h->x[i]=rd(h,pc,a,8);h->x[j]=rd(h,pc,a+8,8);}
static U act(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);h->r->actions++;return out;}
static void sign(H*h,U pc){h->x[30]=act(h,17,pc,UINT64_C(0xd503237f),h->x[30],h->sp);}
static U retab(H*h,U pc){return act(h,18,pc,UINT64_C(0xd65f0fff),h->x[30],h->sp);}
static uint32_t pack(U p,U lo,U hi){return lo<=p&&p<hi?(uint32_t)(((p-lo)/48)|UINT32_C(0x80000000)):(uint32_t)((p-K(0))>>6);}
static U unpack(uint32_t p,U base){return p&UINT32_C(0x80000000)?base+(U)(p&UINT32_C(0x7fffffff))*48:p?K(0)|((U)p<<6):0;}
static void initialize(H*h){
 U page=h->x[11];pair(h,K(810680c),page,0,0);
 U q0[2],q1[2];for(unsigned j=0;j<2;j++)q0[j]=rd(h,K(8106814),K(700eae0)+8*j,8);
 for(unsigned j=0;j<2;j++)q1[j]=rd(h,K(810681c),K(700e780)+8*j,8);
 pair(h,K(8106820),h->sp+0x40,q1[0],q1[1]);pair(h,K(8106820),h->sp+0x50,q0[0],q0[1]);
 pair(h,K(8106824),page+0x10,q1[0],q1[1]);pair(h,K(8106824),page+0x20,q0[0],q0[1]);
 if(!(h->x[12]<=page&&page<h->x[10]))wr(h,K(8106838),page+0x30,4,h->x[8]);
 h->r->initialized=1;h->r->stop=K(810683c);h->r->returned=1;
}
static void release_startup(H*h,U final){
 U page=h->x[0],low=rd(h,K(8106cd4),K(aba0fbc),4),limit=rd(h,K(8106cdc),K(ab5dbc4),4);
 if(low<limit)stop(h,4,K(8106ce8),K(8106ce8),0);
 U secluded=rd(h,K(8106d64),K(aba0bf0),4),target=rd(h,K(8106d6c),K(aba0bec),4),flags=rd(h,K(8106d70),page+0x24,4);
 if(secluded<target)stop(h,4,K(8106d84),K(8106d84),0);
 wr(h,K(8106df4),page+0x24,4,(flags&UINT32_C(0xf7f0ffff))|0x30000);
 U count=rd(h,K(8106dfc),K(aba0fa4),4);wr(h,K(8106e04),K(aba0fa4),4,(uint32_t)(count+1));
 U lo=rd(h,K(8106e0c),K(79d88e0),8),hi=rd(h,K(8106e14),K(ab81af0),8),ppn;
 unsigned array=lo<=page&&page<hi;
 U ordinal=array?(page-lo)/48:0;
 if(array)ppn=(uint32_t)(ordinal+rd(h,K(8106ed4),K(ab81af8),4));else ppn=rd(h,K(8106e24),page+0x30,4);
 U mask=rd(h,array?K(8106edc):K(8106e2c),K(ab60ef0),4),head=K(ab5de40)+(ppn&mask)*64;
 uint32_t hp=pack(head,lo,hi),p=pack(page,lo,hi),tail=(uint32_t)rd(h,K(8106f28),head+4,4);
 if(tail==hp)wr(h,K(8106f34),head,4,p);
 else {U base=tail&UINT32_C(0x80000000)?rd(h,K(8106f80),K(79d68f8),8):0;wr(h,K(8106f8c),unpack(tail,base),4,p);}
 wr(h,K(8106f90),page,4,hp);wr(h,K(8106f90),page+4,4,tail);wr(h,K(8106f94),head+4,4,p);
 h->r->page=page;h->r->enqueued=1;h->r->stop=h->x[30];if(h->r->stop!=final)stop(h,4,h->r->stop,h->r->stop,0);h->r->returned=1;
}
/* The reused function-effect VM API owns all queue/counter/physical reads.
 * Its one-byte query local is materialized in the real active frame before
 * the leaf metadata query starts. No metadata read/result is synthesized. */
static int grab_read(void*o,U pc,U a,unsigned n,U*out){H*h=o;
 if(!h->query_local&&pc==K(8727000)){wr(h,K(810c61c),h->sp+0x2e,1,0);h->query_local=1;}
 return h->b->read(h->b->opaque,pc,a,n,out);
}
static int grab_write(void*o,U pc,U a,unsigned n,U v){H*h=o;return h->b->write(h->b->opaque,pc,a,n,v);}
static int grab_action(void*o,unsigned kind,U pc,U operand,U*out){H*h=o;return h->b->action&&h->b->action(h->b->opaque,kind,pc,operand,out);}
static void grab(H*h){
 U*x=h->x;sign(h,K(810c2f0));h->sp-=0x90;U sp=h->sp;
 for(unsigned i=0;i<5;i++){unsigned r=28-i*2;save(h,K(810c2f8)+4*i,sp+0x30+16*i,r,r-1);}save(h,K(810c30c),sp+0x80,29,30);x[29]=sp+0x80;wr(h,K(810c314),sp+0x28,4,x[0]);
 mapper_bus bus={.opaque=h,.read=grab_read,.write=grab_write,.action=grab_action};vm_page_grab_result r;
 vm_page_grab_reference(&bus,x[0],K(814ce68),1,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;h->r->page=r.page;h->r->physical=r.physical;h->r->stolen=r.stolen;
 if(r.status){h->r->pending=r.pending;stop(h,r.status,r.stop,r.missing,r.width);}
 /* Successful VM return requires its CPU/stack ABI tail before admission. */
 stop(h,4,K(810ca20),K(810ca20),0);
}
static void allocate(H*h,U final){
 U*x=h->x,child_return=x[30];sign(h,K(814cde8));h->sp-=0x70;U sp=h->sp;
 for(unsigned i=0;i<5;i++){unsigned r=28-i*2;save(h,K(814cdf0)+4*i,sp+0x10+16*i,r,r-1);}save(h,K(814ce04),sp+0x60,29,30);x[29]=sp+0x60;x[20]=x[1];x[19]=x[0];
 x[22]=act(h,8,K(814ce14),UINT64_C(0xd538d096),UINT64_C(0xd538d096),0);
 U depth=rd(h,K(814ce18),x[22]+0x1a8,4),disabled=depth;
 if(!depth)disabled=act(h,9,K(814ce2c),UINT64_C(0xd53b4228),UINT64_C(0xd53b4228),0)&0x80;
 if(disabled&&rd(h,K(814ce3c),K(7a92e04),4)>15){x[0]=6;goto done;}
 wr(h,K(814ce50),x[19],8,0);x[23]=rd(h,K(814ce54),x[22]+0xc0,2);wr(h,K(814ce5c),x[22]+0xc0,2,x[23]|4);x[0]=0;x[30]=K(814ce68);grab(h);
 done:restore(h,K(814cff0),sp+0x60,29,30);for(unsigned i=0;i<5;i++){unsigned r=20+2*i;restore(h,K(814cff4)+4*i,sp+0x50-16*i,r,r-1);}h->sp=sp+0x70;
 U next=retab(h,K(814d00c));if(next!=child_return)stop(h,4,next,next,0);
 if(next==K(814ea38)&&x[0]){
  x[19]=0;x[0]=0;sp=h->sp;restore(h,K(814e9ec),sp+0x50,29,30);restore(h,K(814e9f0),sp+0x40,20,19);restore(h,K(814e9f4),sp+0x30,22,21);h->sp+=0x60;next=retab(h,K(814e9fc));
 }
 if(next!=final)stop(h,4,next,next,0);
 h->r->stop=next;h->r->returned=1;h->r->value=x[0];
}
int vm_pmap_alloc_page_reference(const mapper_bus*b,U entry,const U input[31],U sp,U final,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_alloc_page_result*r,pmap_pte_page_state*state){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H h={.b=b,.r=r,.sp=sp,.invoke=invoke,.opaque=opaque};if(input)memcpy(h.x,input,sizeof(h.x));
 if(!setjmp(h.fault)){if(!input)stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,UINT64_C(0xd503237f),0);
  if(entry==K(814cde8))allocate(&h,final);else if(entry==K(810680c))initialize(&h);else if(entry==K(8106ccc))release_startup(&h,final);else stop(&h,4,entry,entry,0);}
 if(state){memcpy(state->x,h.x,sizeof(h.x));state->sp=h.sp;state->sp_known=1;state->known_mask=r->returned&&entry==K(814cde8)?UINT64_C(0x7ff80001):0;}return(int)r->status;
}
