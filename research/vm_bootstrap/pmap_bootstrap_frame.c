/* Original21G93 pmap_bootstrap prologue, with an actual saved outer Frame. */
#include "pmap_bootstrap_frame.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_bootstrap_frame_result*r;pmap_steal_mapping_state f;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U reg(H*h,unsigned j,U pc){if(!(h->f.known_mask>>j&1))stop(h,5,pc,j,8);return h->f.x[j];}
static void set(H*h,unsigned j,U v){h->f.x[j]=v;h->f.known_mask|=UINT64_C(1)<<j;}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n==4?(U)(uint32_t)v:v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);h->r->writes++;}
static void pair(H*h,U pc,U a,unsigned i,unsigned j){U v=reg(h,i,pc),w=reg(h,j,pc);wr(h,pc,a,v);wr(h,pc,a+8,w);}
static void run(H*h){
 U pc=K(8141acc),sp=h->f.sp;if(!h->f.sp_known)stop(h,5,pc,31,8);U lr=reg(h,30,pc),signed_lr=sp;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,17,pc,lr,&signed_lr))stop(h,3,pc,UINT64_C(0xd503237f),0);
 h->r->actions++;set(h,30,signed_lr);h->r->caller_sp=sp;sp-=0x70;h->f.sp=sp;h->r->frame_base=sp;
 pair(h,K(8141ad4),sp+0x20,26,25);pair(h,K(8141ad8),sp+0x30,24,23);pair(h,K(8141adc),sp+0x40,22,21);pair(h,K(8141ae0),sp+0x50,20,19);pair(h,K(8141ae4),sp+0x60,29,30);h->r->saved_lr=signed_lr;
 set(h,29,sp+0x60);set(h,19,reg(h,0,K(8141aec)));wr(h,K(8141af0),sp+0x10,0);set(h,8,K(79d1000));set(h,2,rd(h,K(8141af8),h->f.x[8]+0xc48,4));set(h,0,K(ab81948));set(h,1,K(7059033));set(h,30,K(8141b10));
 h->r->pending=(service_table_call){.pc=K(8141b0c),.target=K(802b5d0),.return_pc=K(8141b10),.arguments={h->f.x[0],h->f.x[1],h->f.x[2]},.defined_argument_mask=7};stop(h,4,K(802b5d0),K(802b5d0),0);
}
int vm_pmap_bootstrap_frame_reference(const mapper_bus*b,U entry,const pmap_steal_mapping_state*input,pmap_bootstrap_frame_result*r,pmap_steal_mapping_state*out){
 if(!r){return 4;}memset(r,0,sizeof(*r));H h={.b=b,.r=r};if(input)h.f=*input;
 if(!setjmp(h.fault)){if(!input||entry!=K(8141acc))stop(&h,4,entry,entry,0);run(&h);}if(out)*out=h.f;return(int)r->status;
}
