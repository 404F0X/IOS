/* Actual87B68 bootstrap page-kind transition, M4/21G101.
 * Its in-RAM loop consumes594E0 directly (it does not call8C08C).
 * Permission changes execute the existing877A8/87100 implementation. */
#include "sptm_boot_retype.h"
#include "sptm_page_permissions.h"
#include "sptm_boot_restrict.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_retype_result*r;service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;unsigned profile,nzcv_known;jmp_buf fault;} H;
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void lp(H*h,U pc,U a,unsigned r,unsigned s){U v=get(h,pc,a,8),w=get(h,pc,a+8,8);h->x[r]=v;h->x[s]=w;}
static void set(H*h,unsigned n,U v){h->x[n]=v;h->known|=UINT64_C(1)<<n;}
static U cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX,sign=UINT64_C(1)<<(width-1);a&=mask;b&=mask;U v=(a-b)&mask;h->nzcv=((v&sign)?8:0)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v)&sign)?1:0);h->nzcv_known=1;return v;}
static U addflags(H*h,U a,U b){U v=a+b;h->nzcv=(v>>63?8:0)|(!v?4:0)|(v<a?2:0)|((~(a^b)&(a^v))>>63);h->nzcv_known=1;return v;}
static U auth(H*h,unsigned kind,U pc,U word,U operand){U out=h->sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);return out;}
static void pending(H*h,U pc,U target,unsigned mask){set(h,30,pc+4);service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(p->arguments,h->x,sizeof(p->arguments));service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,p,&r);stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
static void diagnostic(H*h,unsigned which){U*x=h->x;if(which==0){set(h,8,S(cbd7));set(h,9,0x100);pair(h,S(87d84),h->sp,x[8],x[9]);set(h,0,S(cbaa));pending(h,S(87d90),S(94a44),1);}else{set(h,8,S(cd44));if(which>1)pair(h,which==2?S(87db4):S(87dd0),h->sp+8,x[0],x[1]);put(h,which==1?S(87d9c):which==2?S(87db8):S(87dd4),h->sp,8,x[8]);set(h,0,which==1?S(cd1f):which==2?S(cd5c):S(cd8e));pending(h,which==1?S(87da8):which==2?S(87dc4):S(87de0),which==3?S(94a44):S(94a84),1);}}
static void translate(H*h,unsigned restricted){U*x=h->x;if(!(x[8]&0x100)){set(h,8,get(h,restricted?S(87d40):S(87d28),x[23]+0xb40,8));set(h,9,get(h,restricted?S(87d48):S(87d30),S(59220),8));set(h,8,x[0]-x[8]);set(h,0,x[8]+x[9]);return;}
 set(h,8,get(h,restricted?S(87cd0):S(87c84),x[22]+0xa58,4));if(x[8]){set(h,9,S(a5a68));for(;;){set(h,11,get(h,restricted?S(87cf0):S(87ca4),x[9]-8,8));set(h,10,cmp(h,x[0],x[11],64));if(x[0]>=x[11]){set(h,12,get(h,restricted?S(87cfc):S(87cb0),x[9]+8,4));set(h,11,x[11]+(x[12]<<14));cmp(h,x[11],x[0],64);if(x[11]>x[0]){set(h,8,get(h,restricted?S(87d0c):S(87cc0),x[9],8));set(h,0,x[10]+x[8]);return;}}set(h,9,x[9]+24);set(h,8,cmp(h,x[8],1,64));if(!x[8])break;}}
 pending(h,restricted?S(87c28):S(87d18),S(8d558),1);
}
static void permission(H*h){U*x=h->x;set(h,1,x[21]);set(h,30,S(87d24));U inherited=h->known;sptm_page_permissions_result r;sptm_page_permissions_state s;h->r->permission_calls++;vm_sptm_page_permissions_state_at_reference(h->b,h->base,S(877a8),x,h->sp,S(87d24),h->profile,h->invoke,h->opaque,&r,&s);memcpy(x,s.x,sizeof(h->x));U keep=UINT64_C(0x3fffe0fe);h->known=s.known_mask&(~keep|inherited);h->sp=s.sp;h->nzcv=s.nzcv;h->nzcv_known=s.nzcv_known;h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}}
/* Real87C30 call, using the caller's same Bus, stack and known state. */
static void restrict_call(H*h){
 set(h,1,1);set(h,30,S(87c34));
 sptm_boot_restrict_state input={.known_mask=h->known,.sp=h->sp,.nzcv=h->nzcv,.sp_known=1,.nzcv_known=h->nzcv_known},out;
 memcpy(input.x,h->x,sizeof(input.x));sptm_boot_restrict_result r;
 vm_sptm_boot_restrict_state_at_reference(h->b,h->base,S(8789c),&input,S(87c34),h->profile,h->invoke,h->opaque,&r,&out);
 memcpy(h->x,out.x,sizeof(h->x));h->known=out.known_mask;h->sp=out.sp;h->nzcv=out.nzcv;h->nzcv_known=out.nzcv_known;
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}
}
static void run(H*h,U ret){U*x=h->x,caller_known=h->known;if(h->profile==8)set(h,30,auth(h,17,S(87b68),UINT64_C(0xd503237f),x[30]));h->sp-=0x80;for(unsigned i=0;i<6;i++){unsigned r=i==5?29:28-i*2;pair(h,S(87b70)+i*4,h->sp+0x20+i*16,x[r],x[i==5?30:r-1]);}set(h,29,h->sp+0x70);set(h,8,S(a53f8));set(h,8,get(h,S(87b94),x[8],8));if(!(x[8]&0x100))diagnostic(h,0);if(!(uint32_t)x[1])diagnostic(h,1);set(h,23,S(5b000));set(h,8,get(h,S(87ba4),x[23]+0xb40,8));set(h,9,get(h,S(87bac),S(5bb48),8));cmp(h,x[8],x[0],64);if(x[8]<=x[0])cmp(h,x[9],x[0],64);else{h->nzcv=0;h->nzcv_known=1;}if((h->nzcv&2)==0||(h->nzcv&4))diagnostic(h,2);set(h,10,(uint32_t)((uint32_t)x[1]-1));set(h,10,addflags(h,x[0],x[10]<<14));if(h->nzcv&2)diagnostic(h,3);cmp(h,x[8],x[10],64);if(x[8]>x[10])diagnostic(h,2);cmp(h,x[9],x[10],64);if(x[9]<=x[10])diagnostic(h,2);set(h,8,x[0]-x[8]);set(h,9,x[8]>>14);set(h,24,(uint32_t)((uint32_t)x[9]+(uint32_t)x[1]));cmp(h,(uint32_t)x[24],(uint32_t)x[9],32);if((uint32_t)x[24]>(uint32_t)x[9]){set(h,19,x[3]);set(h,20,x[2]);set(h,9,S(5bb50));set(h,10,0x38);set(h,9,(U)(uint32_t)x[3]*(uint32_t)x[10]+x[9]);set(h,25,x[9]+7);set(h,26,(x[8]>>14)&UINT64_C(0xffffffff));set(h,8,UINT64_C(0x0048000002000002));set(h,27,x[8]>>(x[19]&63));set(h,28,S(59000));set(h,22,S(a5000));for(;;){set(h,8,get(h,S(87c40),x[28]+0x4e0,8));cmp(h,(uint32_t)x[20],0xff,32);unsigned match=(uint32_t)x[20]==0xff;if(!match){set(h,9,x[8]+(x[26]<<4));set(h,9,get(h,S(87c50),x[9]+2,1));cmp(h,(uint32_t)x[9],(uint32_t)x[20],32);match=(uint32_t)x[9]==(uint32_t)x[20];}if(match){set(h,8,x[8]+(x[26]<<4));put(h,S(87c60),x[8]+2,1,x[19]);h->r->changed++;set(h,21,get(h,S(87c64),x[25],1));set(h,8,get(h,S(87c68),x[23]+0xb40,8));set(h,0,x[8]+(x[26]<<14));set(h,8,S(a53f8));set(h,8,get(h,S(87c78),x[8],8));unsigned restricted=(unsigned)x[27]&1;translate(h,restricted);if(restricted)restrict_call(h);else permission(h);}set(h,26,x[26]+1);cmp(h,x[26],x[24],64);if(x[26]==x[24])break;}}
 for(unsigned i=0;i<6;i++){unsigned r=i?18+i*2:29;lp(h,S(87d58)+i*4,h->sp+0x70-i*16,r,i?r-1:30);}h->known=(h->known&~UINT64_C(0x7ff80000))|(caller_known&UINT64_C(0x7ff80000));h->sp+=0x80;U next=h->profile==8?auth(h,18,S(87d74),UINT64_C(0xd65f0fff),x[30]):ret;if(next!=ret)stop(h,4,next,next,0);h->r->value=x[0];h->r->returned=1;h->r->stop=ret;
}
int vm_sptm_boot_retype_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_retype_state*input,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_retype_result*r,sptm_boot_retype_state*out){if(!r)return 4;memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile};if(input){memcpy(h.x,input->x,sizeof(h.x));h.sp=input->sp;h.nzcv=input->nzcv;h.nzcv_known=input->nzcv_known;h.known=input->known_mask;r->pages=(uint32_t)h.x[1];r->old_kind=(uint32_t)h.x[2];r->new_kind=(uint32_t)h.x[3];}if(!setjmp(h.fault)){if(!input||!input->sp_known||(input->known_mask&15)!=15)stop(&h,4,entry,entry,0);if(profile!=7&&profile!=8)stop(&h,3,entry,UINT64_C(0xd503237f),8);if(entry!=base+0x87b68)stop(&h,4,entry,entry,0);run(&h,ret);}if(out){memcpy(out->x,h.x,sizeof(h.x));out->known_mask=h.known;out->sp=h.sp;out->sp_known=input?input->sp_known:0;out->nzcv=h.nzcv;out->nzcv_known=h.nzcv_known;}return(int)r->status;}
