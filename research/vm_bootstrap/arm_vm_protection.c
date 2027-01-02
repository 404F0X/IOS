/* arm_init_sptm.c arm_vm_prot_init, bound to the T8132 21G93/21G101
 * executable. The release binary omits several source-level assertions. */
#include "arm_vm_protection.h"
#include "arm_vm_handoff.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;arm_vm_protection_result*r;U sp,x[31];
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} S;
static void halt(S*s,unsigned st,U pc,U a,U n){s->r->status=st;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->escape,1);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))halt(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))halt(s,2,pc,a,n);s->r->writes++;}
static void pair(S*s,U pc,U a,U x,U y){put(s,pc,a,8,x);put(s,pc,a+8,8,y);}
static U dt(S*s,U pc,U entry,U a,U b,U c,U d,U e,U f){
 U x[31]={a,b,c,d,e,f};x[29]=s->sp+0xa0;x[30]=pc+4;secure_dt_result q;
 vm_secure_dt_reference(s->b,entry,x,s->sp,pc+4,s->profile,s->invoke,s->opaque,&q);
 s->r->reads+=q.reads;s->r->writes+=q.writes;s->r->actions+=q.actions;
 if(q.status||!q.returned){s->r->pending=q.pending;halt(s,q.status?q.status:4,q.stop,q.missing,q.width);}
 return q.value;
}
static U property(S*s,U pc,U entry,U name,U value,U size,U regionpc,U endpc){
 U base=get(s,regionpc,K(7ad53d8),8),end=get(s,endpc,K(7ad53e8),8);
 return dt(s,pc,K(8700d6c),entry,name,value,size,base,end-base);
}
static U physical(S*s,U pc,U pa){
 U x[31]={pa,s->sp+0x48};x[30]=pc+4;arm_vm_handoff_result q;
 vm_arm_vm_handoff_reference(s->b,K(8726c8c),x,s->sp,pc+4,s->profile,s->invoke,s->opaque,&q);
 s->r->reads+=q.reads;s->r->writes+=q.writes;s->r->actions+=q.actions;
 if(q.status||!q.returned){s->r->pending=q.pending;halt(s,q.status?q.status:4,q.stop,q.missing,q.width);}
 return q.value;
}
static void panic_call(S*s,U pc,U message){
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=K(872d078),.return_pc=pc+4,.defined_argument_mask=1};c->arguments[0]=message;
 service_table_callee_result q={.status=4,.stop=c->target,.missing=c->target};if(s->invoke)s->invoke(s->opaque,c,&q);
 halt(s,q.status?q.status:4,q.stop?q.stop:c->target,q.missing?q.missing:c->target,q.width);
}
static void protect(S*s,U ret){
 s->sp-=0xb0;
 for(unsigned i=0;i<5;i++)pair(s,K(8151670)+4*i,s->sp+0x50+16*i,s->x[28-2*i],s->x[27-2*i]);
 pair(s,K(8151684),s->sp+0xa0,s->x[29],s->x[30]);
 U lowest=UINT64_MAX;put(s,K(8151694),K(7ad5490),8,lowest);
 if(get(s,K(815169c),K(7a92d28),8)){
  U pre=get(s,K(81516a8),K(7a92d10),8);if(pre!=UINT64_MAX){lowest=pre;put(s,K(81516b4),K(7ad5490),8,pre);}
 }
 U text=get(s,K(81516bc),K(79d9010),8);if(text<lowest){lowest=text;put(s,K(81516c8),K(7ad5490),8,text);}
 put(s,K(81516d4),K(79d9028),8,0);put(s,K(81516dc),K(79d9030),8,0);
 put(s,K(81516e4),K(79d9038),8,lowest);put(s,K(81516ec),K(79d9040),8,lowest);U lowest_ro=lowest,trust_base=0,trust_size=0;
 U kc=get(s,K(81516f4),K(79d8960),8);
 if(kc&&kc<lowest){
  put(s,K(8151704),K(79d9038),8,kc);
  U ro=get(s,K(815170c),K(79d8970),8);if(ro&&ro<lowest){put(s,K(815171c),K(79d9040),8,ro);lowest_ro=ro;}
  U hi=get(s,K(8151724),K(79d8978),8);if(hi){U old=get(s,K(8151730),K(79d9048),8);if(hi>old)put(s,K(815173c),K(79d9048),8,hi);}
 }
 pair(s,K(8151740),s->sp+0x38,0,0);
 U extra=get(s,K(815174c),K(7ad5560),8);put(s,K(8151754),K(79d9018),8,extra);
 U size=get(s,K(8151758),K(7ad5570),8);put(s,K(8151760),K(79d9020),8,size);
 put(s,K(8151764),s->sp+0x30,4,0);
 (void)dt(s,K(8151778),K(8700a50),0,K(708dc6f),s->sp+0x40,0,0,0);
 U entry=get(s,K(815177c),s->sp+0x40,8);
 U found=property(s,K(81517a8),entry,K(708dc81),s->sp+0x38,s->sp+0x30,K(8151784),K(815178c));
 if((uint32_t)found==1){
  U n=get(s,K(81517b4),s->sp+0x30,4);
  if(n!=16){pair(s,K(815199c),s->sp+0x10,K(705b5fb),0x542);pair(s,K(81519a4),s->sp,n,16);panic_call(s,K(81519b0),K(705b748));}
  U range=get(s,K(81517c0),s->sp+0x38,8),pa=get(s,K(81517c4),range,8);
  put(s,K(81517c8),s->sp+0x48,8,0);U rc=physical(s,K(81517d0),pa);
  U va=get(s,K(81517d4),s->sp+0x48,8);if(rc)va=0;
  lowest=get(s,K(81517e0),K(79d9038),8);
  U len;
  if(va<lowest){
   extra=get(s,K(81517ec),K(79d9018),8);
   if(extra){
    size=get(s,K(81517f4),K(79d9020),8);
    if(va!=extra+size){extra=get(s,K(81519b4),K(79d9018),8);size=get(s,K(81519b8),K(79d9020),8);pair(s,K(81519cc),s->sp+0x10,K(705b5fb),0x54a);pair(s,K(81519d0),s->sp,va,extra+size);panic_call(s,K(81519dc),K(705b790));}
    len=get(s,K(8151804),range+8,8);put(s,K(815180c),K(79d9020),8,size+len);
   }else{put(s,K(815181c),K(79d9018),8,va);len=get(s,K(8151820),range+8,8);put(s,K(8151824),K(79d9020),8,len);}
  }else len=get(s,K(8151814),range+8,8);
  put(s,K(8151828),K(79d9028),8,va);put(s,K(815182c),K(79d9030),8,len);trust_base=va;trust_size=len;
 }
 size=get(s,K(8151830),K(79d9020),8);
 if(size){
  extra=get(s,K(8151838),K(79d9018),8);lowest=get(s,K(815183c),K(79d9038),8);
  if(extra>lowest){U a=get(s,K(8151968),K(79d9018),8),b=get(s,K(815196c),K(79d9038),8);pair(s,K(815197c),s->sp+0x10,K(705b5fb),0x55f);pair(s,K(8151980),s->sp,a,b);panic_call(s,K(815198c),K(705b7ce));}
  put(s,K(8151848),K(79d9038),8,extra);U ro=get(s,K(815184c),K(79d9040),8);if(extra<=ro){put(s,K(8151858),K(79d9040),8,extra);lowest_ro=extra;}
 }
 pair(s,K(815185c),s->sp+0x30,0,0);
 found=property(s,K(8151880),entry,K(705b806),s->sp+0x38,s->sp+0x2c,K(8151860),K(8151864));
 if((uint32_t)found==1){
  found=property(s,K(81518ac),entry,K(705b80c),s->sp+0x30,s->sp+0x28,K(815188c),K(8151890));
  if((uint32_t)found==1){
   U p=get(s,K(81518b8),s->sp+0x30,8),pa=get(s,K(81518bc),p,8);
   if(pa){
    U range=get(s,K(81518c4),s->sp+0x38,8),base=get(s,K(81518c8),range,8);
    if(base){
     put(s,K(81518d0),s->sp+0x48,8,0);U rc=physical(s,K(81518d8),pa),va=get(s,K(81518dc),s->sp+0x48,8);if(rc)va=0;put(s,K(81518ec),K(79d9050),8,va);
     base=get(s,K(81518f0),range,8);put(s,K(81518f4),s->sp+0x48,8,0);rc=physical(s,K(81518fc),base);va=get(s,K(8151900),s->sp+0x48,8);if(rc)va=0;put(s,K(8151910),K(79d9058),8,va);
     lowest=get(s,K(8151914),K(79d9038),8);
     if(va>=lowest){U a=get(s,K(81519e0),K(79d9058),8),b=get(s,K(81519e4),K(79d9038),8);pair(s,K(81519f4),s->sp+0x10,K(705b5fb),0x57e);pair(s,K(81519f8),s->sp,a,b);panic_call(s,K(8151a04),K(705b81e));}
     put(s,K(8151924),K(79d9060),8,lowest);put(s,K(8151928),K(79d9038),8,va);
    }
   }
  }
 }
 lowest=get(s,K(815192c),K(79d9038),8);put(s,K(8151934),K(79d9068),8,lowest);
 U top=get(s,K(815193c),K(79d9070),8);put(s,K(8151944),K(79d9078),8,top);
 /* Private stack restoration is retained to expose unavailable stack bytes. */
 (void)get(s,K(8151948),s->sp+0xa0,8);(void)get(s,K(8151948),s->sp+0xa8,8);
 for(unsigned i=0;i<5;i++){(void)get(s,K(815194c)+4*i,s->sp+0x90-16*i,8);(void)get(s,K(815194c)+4*i,s->sp+0x98-16*i,8);}
 s->r->lowest=lowest;s->r->lowest_ro=lowest_ro;s->r->extra_base=extra;s->r->extra_size=size;s->r->trust_base=trust_base;s->r->trust_size=trust_size;s->r->returned=1;s->r->stop=ret;
}
int vm_arm_vm_protection_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,arm_vm_protection_result*out){
 if(!out)return 4;
 memset(out,0,sizeof(*out));S s={.b=b,.r=out,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};if(x)memcpy(s.x,x,sizeof(s.x));
 if(!setjmp(s.escape)){if(!x||entry!=K(8151668))halt(&s,4,entry,entry,0);if(profile!=7)halt(&s,3,entry,0xd503237f,0);protect(&s,ret);}
 return(int)out->status;
}
