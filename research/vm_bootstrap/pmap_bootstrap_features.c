/* 21G93 original MMFR1-tested-field selection and ordinary pmap boot-arg
 * queries. Public SPTM pmap.c1700 and pexpert/gen/bootargs.c61. */
#include "pmap_bootstrap_features.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_bootstrap_features_result*r;U x[31],sp,nzcv,q[64];jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U v,U w){wr(h,pc,a,8,v);wr(h,pc,a+8,8,w);}
static void save(H*h,U pc,U a,unsigned i,unsigned j){pair(h,pc,a,h->x[i],h->x[j]);}
static void restore(H*h,U pc,U a,unsigned i,unsigned j){h->x[i]=rd(h,pc,a,8);h->x[j]=rd(h,pc,a+8,8);}
static void cmp(H*h,U a,U b,unsigned bits){U m=bits==32?UINT32_MAX:UINT64_MAX,s=UINT64_C(1)<<(bits-1);a&=m;b&=m;U r=(a-b)&m;h->nzcv=(r&s?8:0)|(!r?4:0)|(a>=b?2:0)|(((a^b)&(a^r)&s)?1:0);}
static U act(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);h->r->actions++;return out;}
/* PE_parse_boot_argn_internal(args,key,out,max_len,force_string). Its actual
 * empty-line return is executed here, including prologue and active RETAB. */
static void parse(H*h,U ret){
 U*x=h->x;h->r->parser_calls++;x[30]=act(h,17,K(870136c),UINT64_C(0xd503237f),x[30],h->sp);h->sp-=0x80;U sp=h->sp;
 for(unsigned i=0;i<5;i++){unsigned a=28-i*2;save(h,K(8701374)+4*i,sp+0x20+16*i,a,a-1);}save(h,K(8701388),sp+0x70,29,30);x[29]=sp+0x70;x[25]=0;wr(h,K(8701394),sp+0x18,8,0);cmp(h,x[3],UINT32_MAX,32);
 if((uint32_t)x[3]!=UINT32_MAX){x[23]=x[0];x[21]=rd(h,K(87013a4),x[0],1);if(x[21])stop(h,3,K(87013ac),UINT64_C(0xaa0303f4),0);}
 x[0]=x[25];restore(h,K(87013d8),sp+0x70,29,30);
 for(unsigned i=0;i<5;i++){unsigned a=20+2*i;restore(h,K(87013dc)+4*i,sp+0x60-16*i,a,a-1);}h->sp+=0x80;
 U next=act(h,18,K(87013f4),UINT64_C(0xd65f0fff),x[30],h->sp);if(next!=ret)stop(h,4,next,next,0);h->r->parser_returns++;
}
static void run(H*h){
 U*x=h->x;x[8]=act(h,8,K(8141d70),UINT64_C(0xd5380728),UINT64_C(0xd5380728),0)&PMAP_BOOTSTRAP_MMFR1_TEST_MASK;h->r->tested_field=x[8];h->r->field_known=1;
 h->nzcv=x[8]?0:4;x[8]=x[8]?1:0;x[9]=K(79d8000);wr(h,K(8141d80),x[9]+0x7d8,1,x[8]);h->r->feature_flag=x[8];x[19]=K(7ad5000);
 x[8]=rd(h,K(8141d88),x[19]+0x568,8);x[0]=x[8]+0x6c;x[1]=K(7059038);x[2]=h->sp+0x10;x[3]=8;x[4]=0;x[30]=K(8141da8);parse(h,K(8141da8));if(x[0])stop(h,3,K(8141dac),UINT64_C(0xf9400be8),0);
 x[8]=rd(h,K(8141dd0),x[19]+0x568,8);x[0]=x[8]+0x6c;x[1]=K(70abf96);x[2]=h->sp+0x10;x[3]=8;x[4]=0;x[30]=K(8141df0);parse(h,K(8141df0));if(x[0])stop(h,3,K(8141df4),UINT64_C(0xf9400be8),0);
 x[8]=rd(h,K(8141e1c),x[19]+0x568,8);x[0]=x[8]+0x6c;x[1]=K(7059046);x[2]=K(79d87b0);x[3]=4;x[4]=0;x[30]=K(8141e40);parse(h,K(8141e40));
 x[8]=rd(h,K(8141e40),x[21]+0xe8,8);x[9]=0x3fff;U old=x[8],r=old+x[9];x[8]=r;h->nzcv=(r>>63?8:0)|(!r?4:0)|(r<old?2:0)|((~(old^x[9])&(old^r))>>63);if(r<old)stop(h,4,K(8141e84),K(8141e84),0);x[8]&=~UINT64_C(0x3fff);wr(h,K(8141e54),x[21]+0xe8,8,x[8]);h->r->avail_after=x[8];h->r->value=x[0];h->r->stop=K(8141e58);h->r->returned=1;
}
int vm_pmap_bootstrap_features_reference(const mapper_bus*b,U entry,const U input[31],U sp,const U q[64],U nzcv,unsigned profile,pmap_bootstrap_features_result*r,pmap_steal_mapping_state*f){
 if(!r){return 4;}memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.nzcv=nzcv};if(input)memcpy(h.x,input,sizeof(h.x));if(q)memcpy(h.q,q,sizeof(h.q));
 if(!setjmp(h.fault)){if(!input||!q||entry!=K(8141d70))stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,profile,0);run(&h);}
 if(f){memset(f,0,sizeof(*f));memcpy(f->x,h.x,sizeof(h.x));memcpy(f->q,h.q,sizeof(h.q));f->known_mask=UINT64_C(0x7fffffff);f->sp=h.sp;f->nzcv=h.nzcv;f->sp_known=f->nzcv_known=f->q_known=1;}return(int)r->status;
}
