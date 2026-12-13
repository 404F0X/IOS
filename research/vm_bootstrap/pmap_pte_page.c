/* XNU SPTM pmap_init_pte_page and cold PTD inventory allocation. Algorithms:
 * pmap.c6204 and pmap_data.c1670/1801/1867; PCs/frames from21G93 payload.
 * No allocator, lock slow path, translation or PAC success service. */
#include "pmap_pte_page.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_pte_page_result*r;service_table_invoke_fn invoke;void*opaque;U x[31],sp;unsigned profile;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U v,U w){wr(h,pc,a,8,v);wr(h,pc,a+8,8,w);}
static U act(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);h->r->actions++;return out;}
static void sign_lr(H*h,U pc){if(h->profile==8)h->x[30]=act(h,17,pc,UINT64_C(0xd503237f),h->x[30],h->sp);}
static void branch_return(H*h,U pc,U ret){U next=h->profile==8?act(h,18,pc,UINT64_C(0xd65f0fff),h->x[30],h->sp):h->x[30];if(next!=ret)stop(h,4,next,next,0);}
static void save_pair(H*h,U pc,U a,unsigned i,unsigned j){pair(h,pc,a,h->x[i],h->x[j]);}
static void restore(H*h,U pc,U a,unsigned i,unsigned j){h->x[i]=rd(h,pc,a,8);h->x[j]=rd(h,pc,a+8,8);}
static void pending(H*h,U pc,U target,U mask){service_table_call*q=&h->r->pending;*q=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(q->arguments,h->x,sizeof(q->arguments));h->x[30]=pc+4;service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,q,&r);/* Opaque successful callbacks cannot supply helper CPU/stack effects. */stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
static void panic(H*h,U pc,U msg){h->x[0]=msg;pending(h,pc,K(872d078),1);}
static void kvtophys(H*h,U ret){
 U*x=h->x,va=x[0],out=x[1];sign_lr(h,K(8726990));h->sp-=0x20;save_pair(h,K(8726994),h->sp,20,19);save_pair(h,K(8726998),h->sp+0x10,29,30);x[29]=h->sp+0x10;
 U rc;if(!rd(h,K(87269a4),K(7ad6468),1)){rc=1;goto done;}x[19]=out;if(!out){rc=2;goto done;}x[20]=va;
 U low=rd(h,K(87269bc),K(7ad6490),8),high=rd(h,K(87269c4),K(7ad6498),8);
 if(!(low<=va&&va<high)){x[0]=va;pending(h,K(87269d8),K(8726880),1);}
 U countp=rd(h,K(8726a3c),K(7ad6470),8),n=rd(h,K(8726a40),countp,4);rc=4;
 if(n){U row=rd(h,K(8726a4c),K(7ad6478),8)+16;for(U i=0;i<n;i++,row+=24){U base=rd(h,K(8726a64),row-8,8);if(base>va)continue;U pages=rd(h,K(8726a70),row,4);if(base+(pages<<14)<=va)continue;U pa=rd(h,K(8726a80),row-16,8)+(va-base);wr(h,K(8726a90),out,8,pa);rc=0;break;}}
 done:x[0]=rc;restore(h,K(8726c80),h->sp+0x10,29,30);restore(h,K(8726c84),h->sp,20,19);h->sp+=0x20;branch_return(h,K(8726c88),ret);
}
static void unlock(H*h,U ret){
 U*x=h->x;sign_lr(h,K(802fb84));h->sp-=0x10;save_pair(h,K(802fb88),h->sp,29,30);x[29]=h->sp;wr(h,K(802fb90),x[0],8,0);
 U thread=act(h,8,K(802fb94),UINT64_C(0xd538d088),UINT64_C(0xd538d088),0),depth=rd(h,K(802fb98),thread+0x1a8,4);
 if(!depth)pending(h,K(802fbc0),K(8736d80),0);
 depth=(uint32_t)(depth-1);wr(h,K(802fba4),thread+0x1a8,4,depth);
 if(!depth){U cpu=rd(h,K(802fbac),thread+0x1a0,8),ast=rd(h,K(802fbb0),cpu+0x44,1);if(ast&4)stop(h,4,K(802fbc4),K(802fbc4),0);}
 restore(h,K(802fbb8),h->sp,29,30);h->sp+=0x10;branch_return(h,K(802fbbc),ret);
}
static void ptd_alloc(H*h,U ret){
 U*x=h->x;sign_lr(h,K(814e924));h->sp-=0x60;U sp=h->sp;save_pair(h,K(814e92c),sp+0x30,22,21);save_pair(h,K(814e930),sp+0x40,20,19);save_pair(h,K(814e934),sp+0x50,29,30);x[29]=sp+0x50;x[19]=x[0];
 U thread=act(h,8,K(814e940),UINT64_C(0xd538d081),UINT64_C(0xd538d081),0);x[1]=thread;U depth=rd(h,K(814e944),thread+0x1a8,4);wr(h,K(814e94c),thread+0x1a8,4,(uint32_t)(depth+1));
 U old=rd(h,K(814e958),K(abea880),8);if(old)stop(h,3,K(814ea00),UINT64_C(0xd503205f),0);
 old=rd(h,K(814e960),K(abea880),8);wr(h,K(814e960),K(abea880),8,old?old:thread);if(old){x[0]=K(abea880);x[2]=K(79d1d10);pending(h,K(814ea14),K(802f9cc),7);}
 x[20]=K(abea000);U count=rd(h,K(814e970),K(abea878),4);x[21]=K(abea000);
 if(!count){wr(h,K(814ea1c),sp+0x20,8,0);x[0]=K(abea880);x[30]=K(814ea2c);unlock(h,K(814ea2c));x[0]=sp+0x20;x[1]=x[19];pending(h,K(814ea34),K(814cde8),3);}
 U ptd=rd(h,K(814e97c),K(abea870),8);x[19]=ptd;
 if(!ptd){pair(h,K(814eab4),sp+8,count,ptd);wr(h,K(814eab8),sp,8,K(705b21e));panic(h,K(814eac4),K(705b1d8));}
 U next=rd(h,K(814e988),ptd,8);count=(uint32_t)(count-1);if(count&&!next)next=ptd+24;wr(h,K(814e99c),K(abea870),8,next);wr(h,K(814e9a0),K(abea878),4,count);
 x[0]=K(abea880);x[30]=K(814e9b0);unlock(h,K(814e9b0));
 U index=(uint32_t)((uint32_t)(ptd&0x3ff8)*UINT32_C(0xaaab))>>20,index2=(uint32_t)index*2;
 U info=(ptd&~UINT64_C(0x3fff))+rd(h,K(814e9c8),K(79d88c4),4);wr(h,K(814e9d8),ptd+0x10,8,info+index2);pair(h,K(814e9e0),ptd,0,UINT64_MAX);wr(h,K(814e9e4),info+index2,2,0);x[0]=ptd;h->r->ptd=ptd;
 restore(h,K(814e9ec),sp+0x50,29,30);restore(h,K(814e9f0),sp+0x40,20,19);restore(h,K(814e9f4),sp+0x30,22,21);h->sp=sp+0x60;branch_return(h,K(814e9fc),ret);
}
static void init_page(H*h,U ret){
 U*x=h->x;sign_lr(h,K(814105c));h->sp-=0xa0;U sp=h->sp;for(unsigned i=0;i<4;i++){unsigned r=26-2*i;save_pair(h,K(8141064)+4*i,sp+0x50+16*i,r,r-1);}save_pair(h,K(8141074),sp+0x90,29,30);x[29]=sp+0x90;x[23]=x[4];x[22]=x[3];x[20]=x[2];x[19]=x[1];x[21]=x[0];
 wr(h,K(8141090),sp+0x48,8,0);x[1]=sp+0x48;x[0]=x[19];x[30]=K(81410a0);kvtophys(h,K(81410a0));
 if(x[0]){pair(h,K(8141180),sp+0x10,K(7058f9c),0x1eda);pair(h,K(8141184),sp,K(705967a),x[19]);panic(h,K(8141190),K(705964b));}
 U pa=rd(h,K(81410a4),sp+0x48,8),first=rd(h,K(81410ac),K(7a64c70),8);x[25]=pa-first;x[24]=K(79d8000);
 U pv=rd(h,K(81410bc),K(79d88b0),8),slot=pv+((U)(uint32_t)(x[25]>>14))*8,pvh=rd(h,K(81410c0),slot,8),kind=pvh&3;h->r->pvh=slot;
 if(kind==3)x[23]=(pvh&~UINT64_C(3))|UINT64_C(0x7440000000000000);
 else if(kind){pair(h,K(81411d0),sp+8,K(7058f9c),0x1f2f);wr(h,K(81411d4),sp,8,x[19]);panic(h,K(81411e0),K(70596f0));}
 else{
  if(!(uint32_t)x[23]){pair(h,K(81411f0),sp+8,K(7058f9c),0x1f2a);wr(h,K(81411f4),sp,8,x[19]);panic(h,K(8141200),K(70596bf));}
  x[0]=1;x[30]=K(81410e0);ptd_alloc(h,K(81410e0));if(!x[0]){pair(h,K(8141218),sp+8,K(7058f9c),0x1f25);wr(h,K(814121c),sp,8,K(70596ac));panic(h,K(8141228),K(705968a));}
  x[23]=x[0];x[25]=(uint32_t)(x[25]>>14);wr(h,K(81410ec),x[0],8,x[21]);x[0]=x[21];x[1]=0x18;
  /* pmap_tt_ledger_credit has a complete real kernel-pmap return path. */
  x[30]=K(81410fc);if(x[0]!=K(ab81820))stop(h,4,K(813caec),K(813caec),0);
  U tag=(x[23]&UINT64_C(0x8bbffffffffffffc))|3;pv=rd(h,K(814110c),K(79d88b0),8);slot=pv+x[25]*8;wr(h,K(8141110),slot,8,tag);
 }
 h->r->ptd=x[23];U owner=rd(h,K(8141124),x[23],8);if(owner!=x[21]){
  pair(h,K(81411a0),sp+0x30,K(705b03d),0x766);pair(h,K(81411a4),sp+0x20,x[22],x[19]);pair(h,K(81411b0),sp+0x10,x[21],x[20]);pair(h,K(81411bc),sp,K(705b276),x[23]);panic(h,K(81411c0),K(705b231));
 }
 U attr=rd(h,K(8141130),x[21]+0x20,8),geometry=rd(h,K(8141138),attr,8),mask=rd(h,K(8141144),geometry+(U)(uint32_t)(x[22]-1)*0x38+8,8);wr(h,K(814114c),x[23]+8,8,x[20]&~mask);
 restore(h,K(8141150),sp+0x90,29,30);for(unsigned i=0;i<4;i++){unsigned r=20+2*i;restore(h,K(8141154)+4*i,sp+0x80-16*i,r,r-1);}h->sp=sp+0xa0;branch_return(h,K(8141168),ret);
}
int vm_pmap_pte_page_state_reference(const mapper_bus*b,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_pte_page_result*r,pmap_pte_page_state*state){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.sp=sp,.profile=profile};if(input)memcpy(h.x,input,sizeof(h.x));
 if(!setjmp(h.fault)){if(!input)stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,UINT64_C(0xd503237f),0);if(entry==K(814105c))init_page(&h,ret);else if(entry==K(814e924))ptd_alloc(&h,ret);else stop(&h,4,entry,entry,0);r->value=h.x[0];r->returned=1;r->stop=ret;}
 if(state){memcpy(state->x,h.x,sizeof(h.x));state->known_mask=UINT64_C(0x7ff80001);state->sp=h.sp;state->sp_known=1;state->nzcv_known=0;}return(int)r->status;
}
int vm_pmap_pte_page_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_pte_page_result*r){return vm_pmap_pte_page_state_reference(b,entry,x,sp,ret,profile,invoke,opaque,r,0);}
