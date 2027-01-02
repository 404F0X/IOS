/* Actual86C4C: frame metadata selects address/ASID operand and TLBI opcode.
 * Issue is an explicit architecture request, separate from completion. */
#include "sptm_tlb_dispatch.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;service_table_invoke_fn invoke;void*opaque;
 sptm_tlb_dispatch_result*r;U base,x[31],known,sp,nzcv;unsigned profile,sp_known,nzcv_known;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void lp(H*h,U pc,U a,unsigned first,unsigned second){U x=rd(h,pc,a,8),y=rd(h,pc,a+8,8);h->x[first]=x;h->x[second]=y;}
static void cmp(H*h,U a,U b,unsigned bits){U mask=bits==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U r=(a-b)&mask;unsigned s=bits-1;h->nzcv=((r>>s)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>s)&1);h->nzcv_known=1;}
static void tst(H*h,U v){h->nzcv=((v>>63)<<3)|((v==0)<<2);h->nzcv_known=1;}
static U auth(H*h,unsigned kind,U pc,U word,U value){U out=h->sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))stop(h,3,pc,word,0);return out;}
static void pending(H*h,U pc,U target,unsigned mask){h->x[30]=pc+4;h->known|=UINT64_C(1)<<30;service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(p->arguments,h->x,sizeof(p->arguments));service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,p,&r):0;if(!ok||r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);stop(h,4,pc,pc,0);}
static void metadata(H*h){
 U*x=h->x,caller=h->sp,ret=S(86c78);x[30]=ret;
 if(h->profile==8)x[30]=auth(h,17,S(8c08c),UINT64_C(0xd503237f),x[30]);
 h->sp-=0x20;pair(h,S(8c094),h->sp+0x10,x[29],x[30]);x[29]=h->sp+0x10;x[8]=x[0];x[9]=rd(h,S(8c0a4),S(5bb40),8);x[10]=rd(h,S(8c0ac),S(5bb48),8);h->known|=UINT64_C(0x60000701);
 cmp(h,x[9],x[0],64);if(x[9]<=x[0])cmp(h,x[10],x[0],64);else h->nzcv=0;
 if(x[9]<=x[0]&&x[10]>x[0]){x[8]=(x[8]-x[9])>>14;x[9]=rd(h,S(8c140),S(594e0),8);x[0]=x[9]+(U)(uint32_t)x[8]*16;}
 else{
  x[0]=0;x[9]=x[8]>>46;
  if(!x[9]){x[9]=S(59000);x[10]=rd(h,S(8c0cc),x[9]+0x4c8,4);
   if(x[10]){x[8]>>=14;wr(h,S(8c0d8),h->sp,8,0);x[10]=1;wr(h,S(8c0e0),h->sp+8,4,x[8]);wr(h,S(8c0e0),h->sp+12,4,x[10]);x[10]=S(a53f8);x[10]=rd(h,S(8c0ec),x[10],8);
    if(!(x[10]&0x800))stop(h,4,S(8c154),S(8c154),0);
    x[1]=rd(h,S(8c0f8),S(594d0),8);x[2]=rd(h,S(8c0fc),x[9]+0x4c8,4);x[16]=S(8d520);x[17]=0xe4fe;h->known|=UINT64_C(0x30006);stop(h,3,S(8c10c),UINT64_C(0xdac10230),0);
   }
  }
  x[8]=S(9c004);cmp(h,x[0],0,64);if(!x[0])x[0]=x[8];
 }
 lp(h,S(8c148),h->sp+0x10,29,30);h->sp=caller;
 if(h->profile==8){U next=auth(h,18,S(8c150),UINT64_C(0xd65f0fff),x[30]);if(next!=ret)stop(h,4,next,next,0);}
 h->r->metadata=x[0];
}
static void diagnostic(H*h,unsigned which){
 U*x=h->x;
 if(which==0){x[8]=S(caba);pair(h,S(86f00),h->sp,x[8],x[20]);x[0]=S(cace);pending(h,S(86f0c),S(94a84),1);}
 if(which==1){x[8]=0x200000;pair(h,S(86f14),h->sp+0x10,x[8],x[10]);x[8]=S(ca76);x[9]=2;pair(h,S(86f24),h->sp,x[8],x[9]);x[0]=S(ca3b);pending(h,S(86f30),S(94a84),1);}
 if(which==2){x[9]=S(caba);pair(h,S(86f3c),h->sp+8,x[8],x[22]);wr(h,S(86f40),h->sp,8,x[9]);x[0]=S(ca8b);pending(h,S(86f4c),S(94a44),1);}
 x[8]=S(caba);pair(h,which==3?S(86f5c):S(86f78),h->sp,x[8],x[19]);x[0]=which==3?S(cb00):S(cb22);pending(h,which==3?S(86f68):S(86f84),S(94a44),1);
}
static unsigned clz64(U n){unsigned z=0;if(!n)return 64;for(U b=UINT64_C(1)<<63;!(n&b);b>>=1)z++;return z;}
static U opcode(H*h,U target){
 if(target==S(86d9c))return UINT64_C(0xd5088269);
 if(target==S(86dec))return UINT64_C(0xd5088369);
 if(target==S(86e1c))return UINT64_C(0xd5088229);
 if(target==S(86e4c))return UINT64_C(0xd5088329);
 if(target==S(86e58))return UINT64_C(0xd50882a9);
 if(target==S(86e64))return UINT64_C(0xd5089229);
 if(target==S(86e70))return UINT64_C(0xd50892a9);
 if(target==S(86e7c))return UINT64_C(0xd50882e9);
 if(target==S(86e88))return UINT64_C(0xd5089269);
 if(target==S(86e94))return UINT64_C(0xd50892e9);
 if(target==S(86ea0))return UINT64_C(0xd5089329);
 if(target==S(86eac))return UINT64_C(0xd50893a9);
 if(target==S(86eb8))return UINT64_C(0xd5089369);
 if(target==S(86ec4))return UINT64_C(0xd50893e9);
 if(target==S(86ed0))return UINT64_C(0xd50883a9);
 if(target==S(86edc))return UINT64_C(0xd50883e9);
 stop(h,4,target,target,0);return 0;
}
static void issue(H*h,U target){
 if(target==S(86f50))diagnostic(h,3);
 if(target==S(86f6c))diagnostic(h,4);
 U word=opcode(h,target),pc=target+4,out=0;h->r->opcode=word;h->r->operand=h->x[9];h->r->actions++;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,20,pc,h->x[9],&out))stop(h,3,pc,word,0);
 h->r->emitted++;
}
static void select_instruction(H*h,U table,U anchor,U read_pc){
 U*x=h->x;cmp(h,x[16],5,64);if(x[16]>5)x[16]=0;x[17]=table;
 x[16]=(U)(int64_t)(int32_t)rd(h,read_pc,x[17]+x[16]*4,4);x[17]=anchor;x[16]+=x[17];h->known|=UINT64_C(0x30000);issue(h,x[16]);
}
static void run(H*h,U ret){
 U*x=h->x;U input_known=h->known;
 if((h->known&15)!=15||!h->sp_known)stop(h,4,S(86c4c),S(86c4c),0);
 if(h->profile==8)x[30]=auth(h,17,S(86c4c),UINT64_C(0xd503237f),x[30]);
 h->sp-=0x50;pair(h,S(86c54),h->sp+0x20,x[22],x[21]);pair(h,S(86c58),h->sp+0x30,x[20],x[19]);pair(h,S(86c5c),h->sp+0x40,x[29],x[30]);x[29]=h->sp+0x40;
 x[19]=x[3];x[21]=x[2];x[20]=x[1];x[22]=x[0];h->known|=UINT64_C(0x60780000);metadata(h);
 x[8]=rd(h,S(86c78),x[0]+2,1);h->r->frame_kind=x[8];cmp(h,(uint32_t)x[8],18,32);
 if(x[8]!=18){cmp(h,(uint32_t)x[8],17,32);if(x[8]!=17){cmp(h,(uint32_t)x[8],8,32);if(x[8]!=8)diagnostic(h,2);}}
 if(x[8]==17){x[8]=rd(h,S(86ca0),x[0]+4,2);x[9]=x[8]<<48;x[8]=x[19];}
 else{x[9]=0;x[8]=(uint32_t)x[19]|0x10000u;}
 h->r->format=x[8];x[10]=S(5c758);x[11]=rd(h,S(86cb4),x[0]+10,1);x[11]=rd(h,S(86cb8),x[10]+x[11]*8,8);x[10]=rd(h,S(86cbc),x[11]+0x48,8);x[10]--;tst(h,x[10]&x[20]);h->known|=UINT64_C(0xc00);if(x[10]&x[20])diagnostic(h,0);
 cmp(h,(uint32_t)x[21],2,32);
 if((uint32_t)x[21]>=2){
  x[10]=(uint32_t)x[21];x[12]=x[10]-2;x[13]=0x1fffff;cmp(h,x[12],x[13],64);h->known|=UINT64_C(0x3000);if(x[12]>=x[13])diagnostic(h,1);
  x[11]=rd(h,S(86ce8),x[11]+0x50,8);x[12]=x[11]>>1;x[13]=clz64(x[10]-1);x[14]=(uint32_t)(62-(uint32_t)x[13]);x[15]=UINT64_C(0xcccccccd);x[14]=(U)(uint32_t)x[14]*(uint32_t)x[15];x[14]>>=34;cmp(h,(uint32_t)x[13],63,32);x[13]=(uint32_t)x[13]==63?0:(uint32_t)x[14];x[14]=(uint32_t)((uint32_t)x[13]*5+1);x[15]=UINT32_C(1)<<(x[14]&31);x[10]=(uint32_t)((uint32_t)x[10]+(uint32_t)x[15]);x[10]=(uint32_t)(x[10]-1);x[15]=(uint32_t)(-(uint32_t)x[15]);x[10]&=x[15];x[10]>>=x[14]&63;
  x[11]=(x[20]>>(x[11]&63))&UINT64_C(0x1fffffffff);x[11]=(x[11]&~(UINT64_C(0x3ffff)<<46))|((x[12]&0x3ffff)<<46);x[10]=UINT64_C(0xffffff8000000000)+(x[10]<<39);x[12]=UINT64_C(0xfffec00000000000);x[10]|=x[13]<<44;x[11]+=x[12];x[10]|=x[11];x[9]|=x[10];h->known|=UINT64_C(0xf000);
  cmp(h,(uint32_t)x[8],5,32);if((uint32_t)x[8]<=5){x[16]=(uint32_t)x[8];select_instruction(h,S(86fb8),S(86e10),S(86e0c));}
  else{x[16]=(uint32_t)(x[8]-0x10000);cmp(h,(uint32_t)x[16],5,32);if((uint32_t)x[16]>5)diagnostic(h,3);select_instruction(h,S(86fd0),S(86d90),S(86d8c));}
 }else{
  cmp(h,(uint32_t)x[21],1,32);if((uint32_t)x[21]==1){x[10]=(x[20]>>12)&UINT64_C(0xfffffffffff);x[9]|=x[10];cmp(h,(uint32_t)x[8],5,32);
   if((uint32_t)x[8]<=5){x[16]=(uint32_t)x[8];select_instruction(h,S(86f88),S(86e40),S(86e3c));}
   else{x[16]=(uint32_t)(x[8]-0x10000);cmp(h,(uint32_t)x[16],5,32);if((uint32_t)x[16]>5)diagnostic(h,4);select_instruction(h,S(86fa0),S(86de0),S(86ddc));}
  }
 }
 lp(h,S(86ee4),h->sp+0x40,29,30);lp(h,S(86ee8),h->sp+0x30,20,19);lp(h,S(86eec),h->sp+0x20,22,21);h->sp+=0x50;
 h->known=(h->known&~UINT64_C(0x20780000))|(input_known&UINT64_C(0x20780000));
 U next=h->profile==8?auth(h,18,S(86ef4),UINT64_C(0xd65f0fff),x[30]):ret;if(next!=ret)stop(h,4,next,next,0);h->r->value=x[0];h->r->returned=1;h->r->stop=next;
}
/* The caller retains the partial frame across a deferred architecture action. */
static void execute_dispatch(H *h, U entry, U ret) {
    if (setjmp(h->fault)) return;
    if ((h->profile != 7 && h->profile != 8) || entry != S(86c4c))
        stop(h, 4, entry, entry, 0);
    run(h, ret);
}
int vm_sptm_tlb_dispatch_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_tlb_dispatch_state*in,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_tlb_dispatch_result*r,sptm_tlb_dispatch_state*out){
 if(!r||!in)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile,.known=in->known_mask,.sp=in->sp,.nzcv=in->nzcv,.sp_known=in->sp_known,.nzcv_known=in->nzcv_known};memcpy(h.x,in->x,sizeof(h.x));
 execute_dispatch(&h, entry, ret);
 if(out){memcpy(out->x,h.x,sizeof(h.x));out->known_mask=h.known;out->sp=h.sp;out->nzcv=h.nzcv;out->sp_known=h.sp_known;out->nzcv_known=h.nzcv_known;}return(int)r->status;
}
