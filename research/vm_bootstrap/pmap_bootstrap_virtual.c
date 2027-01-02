/* pmap_bootstrap's actual ASID carveout, two libsptm_phystokv calls,
 * bzero and virtual-space publications. Public SPTM pmap.c1649..1665;
 * exact registers, accesses and branches come from21G93 KC words. */
#include "pmap_bootstrap_virtual.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_bootstrap_virtual_result*r;U x[31],sp,nzcv,q[64];jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void cmp(H*h,U a,U b,unsigned bits){U sign=UINT64_C(1)<<(bits-1),mask=bits==32?UINT32_MAX:UINT64_MAX;a&=mask;b&=mask;U r=(a-b)&mask;h->nzcv=(r&sign?8:0)|(!r?4:0)|(a>=b?2:0)|(((a^b)&(a^r)&sign)?1:0);}
static U adds(H*h,U a,U b){U r=a+b;h->nzcv=(r>>63?8:0)|(!r?4:0)|(r<a?2:0)|((~(a^b)&(a^r))>>63);return r;}
static U act(H*h,unsigned kind,U pc,U word,U operand,U modifier){U out=modifier;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out)){if(kind==10&&out==2)stop(h,2,pc,operand&~UINT64_C(63),64);stop(h,3,pc,word,0);}h->r->actions++;return out;}
/* Same original libsptm24B row algorithm as arm_vm_handoff.c:translate.
 * This raw-frame adapter retains every volatile register and return PC. */
static void translate(H*h){
 U*x=h->x;x[8]=K(7ad6000);x[8]=rd(h,K(8726c94),x[8]+0x468,1);if(!x[8]){x[0]=1;return;}
 if(!x[1]){x[0]=2;return;}x[8]=K(7ad6000);x[8]=rd(h,K(8726ca4),x[8]+0x470,8);x[8]=rd(h,K(8726ca8),x[8],4);if(!x[8]){x[0]=4;return;}
 x[9]=K(7ad6000);x[9]=rd(h,K(8726cb4),x[9]+0x478,8);x[9]+=8;
 for(;;){x[10]=rd(h,K(8726ccc),x[9]-8,8);cmp(h,x[10],x[0],64);
  if(x[10]<=x[0]){x[11]=rd(h,K(8726cd8),x[9]+8,4);x[11]=x[10]+(x[11]<<14);cmp(h,x[11],x[0],64);if(x[11]>x[0])break;}
  x[9]+=24;U old=x[8];x[8]--;cmp(h,old,1,64);if(!x[8]){x[0]=4;return;}
 }
 x[8]=rd(h,K(8726ce8),x[9],8);x[9]=x[0]-x[10];x[8]=adds(h,x[8],x[9]);if(!x[8]){x[0]=4;return;}x[0]=0;wr(h,K(8726cfc),x[1],8,x[8]);
}
static void zero(H*h){
 U*x=h->x;x[30]=act(h,17,K(7fc0c00),UINT64_C(0xd503237f),x[30],h->sp);h->sp-=16;pair(h,K(7fc0c04),h->sp,x[29],x[30]);x[29]=h->sp;x[2]=x[1];x[1]=0;x[3]=x[0];cmp(h,x[2],0x80,64);
 U restore_pc=K(7fc0c70),ret_pc=K(7fc0c74);
 if(x[2]<0x80){
  for(;;){U n=x[2];x[2]-=8;cmp(h,n,8,64);if(n<8)break;wr(h,K(7fc0cfc),x[3],8,x[1]);x[3]+=8;}
  x[2]=adds(h,x[2],8);if(x[2])do{wr(h,K(7fc0d10),x[3],1,x[1]);x[3]++;U n=x[2];x[2]--;cmp(h,n,1,64);}while(x[2]);
  restore_pc=K(7fc0d20);ret_pc=K(7fc0d24);goto restore;
 }
 for(unsigned j=0;j<4;j++){pair(h,K(7fc0c20)+4*j,x[0]+16*j,x[1],x[1]);}x[3]=x[0]+64;x[3]&=~UINT64_C(63);x[2]+=x[0];x[4]=x[3]+64;
 U old=x[2];x[2]-=x[4];cmp(h,old,x[4],64);
 if(old>x[4])for(;;){(void)act(h,10,K(7fc0c48),UINT64_C(0xd50b7423),x[3],0);x[3]+=64;old=x[2];x[2]-=64;cmp(h,old,64,64);if(old<=64)break;}
 x[3]+=x[2];for(unsigned j=0;j<4;j++)pair(h,K(7fc0c5c)+4*j,x[3]+16*j,x[1],x[1]);
 restore:h->sp=x[29];x[29]=rd(h,restore_pc,h->sp,8);x[30]=rd(h,restore_pc,h->sp+8,8);h->sp+=16;
 U next=act(h,18,ret_pc,UINT64_C(0xd65f0fff),x[30],h->sp);if(next!=K(8141c60))stop(h,4,next,next,0);
}
static void run(H*h){
 U*x=h->x;U sp=h->sp;x[21]=K(79d9000);x[8]=rd(h,K(8141be8),x[21]+0xe8,8);x[8]+=7;x[20]=x[8]&~UINT64_C(7);h->r->bitmap_pa=x[20];wr(h,K(8141bf4),x[21]+0xe8,8,x[20]);wr(h,K(8141bf8),sp+0x18,8,0);x[1]=sp+0x18;x[0]=x[20];x[30]=K(8141c08);translate(h);
 x[8]=rd(h,K(8141c08),sp+0x18,8);cmp(h,x[0],0,32);if((uint32_t)x[0])x[8]=0;x[22]=K(79d8000);wr(h,K(8141c18),x[22]+0x7d0,8,x[8]);h->r->bitmap_va=x[8];
 x[8]=rd(h,K(8141c1c),x[21]+0xe8,8);x[9]=0x3fff;x[8]+=x[25];U a=x[8];x[8]=adds(h,x[8],x[9]);if(x[8]<a)stop(h,4,K(8141e80),K(8141e80),0);x[8]&=~UINT64_C(0x3fff);wr(h,K(8141c34),x[21]+0xe8,8,x[8]);
 wr(h,K(8141c38),sp+0x18,8,0);x[1]=sp+0x18;x[0]=x[20];x[30]=K(8141c48);translate(h);x[8]=rd(h,K(8141c48),sp+0x18,8);x[9]=rd(h,K(8141c4c),x[21]+0xe8,8);x[1]=x[9]-x[20];h->r->bitmap_bytes=x[1];cmp(h,x[0],0,32);x[0]=(uint32_t)x[0]?0:x[8];x[30]=K(8141c60);zero(h);
 x[8]=K(ab819a0);pair(h,K(8141c68),x[8],x[8],x[8]);pair(h,K(8141c6c),x[23]+0x40,x[8],x[8]);pair(h,K(8141c70),x[8],x[23],x[23]);x[8]=K(ab81000);wr(h,K(8141c78),x[8]+0xb48,8,x[19]);h->r->virtual_start=x[19];x[8]=UINT64_C(0xfffffe8fffffffff);x[9]=K(ab81000);wr(h,K(8141c84),x[9]+0x9b0,8,x[8]);h->r->virtual_end=x[8];h->r->published=1;h->r->returned=1;h->r->value=x[0];h->r->stop=K(8141c88);
}
int vm_pmap_bootstrap_virtual_reference(const mapper_bus*b,U entry,const U input[31],U sp,U endpoint,const U q[64],U nzcv,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_bootstrap_virtual_result*r,pmap_steal_mapping_state*f){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.nzcv=nzcv};if(input)memcpy(h.x,input,sizeof(h.x));if(q)memcpy(h.q,q,sizeof(h.q));
 if(!setjmp(h.fault)){if(!input||!q||entry!=K(8141be4)||endpoint!=K(8141c88))stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,profile,0);run(&h);}
 if(f){memset(f,0,sizeof(*f));memcpy(f->x,h.x,sizeof(h.x));memcpy(f->q,h.q,sizeof(h.q));f->known_mask=UINT64_C(0x7fffffff);f->sp=h.sp;f->nzcv=h.nzcv;f->sp_known=f->nzcv_known=f->q_known=1;}return(int)r->status;
}
