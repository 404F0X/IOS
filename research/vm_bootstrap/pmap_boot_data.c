/* 21G93 SPTM pmap_data_bootstrap, source pmap_data.c:274..385.
 * Early allocation is the real avail_start carveout, not an allocator service.
 * DT queries and physical translations execute against the recipient Bus. */
#include "pmap_boot_data.h"
#include "secure_dt.h"
#include "arm_vm_handoff.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define AVAIL K(79d90e8)
typedef struct {const mapper_bus*b;pmap_boot_data_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static U action(H*h,unsigned kind,U pc,U operand){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&v)){
 if(kind==10&&v==2)halt(h,2,pc,operand&~UINT64_C(63),64);
 halt(h,3,pc,kind==10?UINT64_C(0xd50b7423):operand,0);
 }h->r->actions++;return v;}
static U call(H*h,U pc,U target,U ret,U arg0){
 service_table_call*q=&h->r->pending;*q=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.arguments={arg0},.defined_argument_mask=1};
 service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,q,&r):0;
 if(!ok||r.status||!r.returned)halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);
 memset(q,0,sizeof(*q));return r.value;
}
static void panic_call(H*h,U pc,U msg){(void)call(h,pc,K(872d078),pc+4,msg);halt(h,4,pc+4,pc+4,0);}
static U dt_call(H*h,U entry,const U x[31],U sp,U ret){
 secure_dt_result r;vm_secure_dt_reference(h->b,entry,x,sp,ret,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
static U translate(H*h,U pa,U out,U sp,U ret){
 U x[31]={0};x[0]=pa;x[1]=out;x[30]=ret;arm_vm_handoff_result r;
 vm_arm_vm_handoff_reference(h->b,K(8726c8c),x,sp,ret,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
/* pmap_compute_pv_targets: real lookup followed by three property queries.
 * The output pointers and lengths are the callee's actual stack locations. */
static void pv_targets(H*h,U caller_sp){
 U sp=caller_sp-0x60,x[31]={0};pair(h,K(814cc80),sp+0x20,0,0);wr(h,K(814cc84),sp+0x1c,4,0);
 x[0]=0;x[1]=K(70af8dc);x[2]=sp+0x28;x[29]=sp+0x50;x[30]=K(814cc9c);
 (void)dt_call(h,K(8700a50),x,sp,K(814cc9c));U node=rd(h,K(814cc9c),sp+0x28,8);
 static const U root_pc[]={K(814cca4),K(814ccf0),K(814cd38)},end_pc[]={K(814ccac),K(814ccf4),K(814cd3c)};
 static const U key[]={K(705b072),K(705b0b6),K(705b104)},call_pc[]={K(814ccc8),K(814cd10),K(814cd58)};
 static const U size_pc[]={K(814ccd4),K(814cd1c),K(814cd64)},ptr_pc[]={K(814cce0),K(814cd28),K(814cd70)};
 static const U read_pc[]={K(814cce4),K(814cd2c),K(814cd74)},write_pc[]={K(814ccec),K(814cd34),K(814cd7c)};
 static const U panic_pc[]={K(814cda0),K(814cdbc),K(814cdd8)},panic_bl[]={K(814cdac),K(814cdc8),K(814cde4)};
 static const U message[]={K(705b080),K(705b0c9),K(705b115)},line[]={0x461,0x468,0x46f};
 for(unsigned j=0;j<3;j++){
  U root=rd(h,root_pc[j],K(7ad53d8),8),end=rd(h,end_pc[j],K(7ad53e8),8);
  memset(x,0,sizeof(x));x[0]=node;x[1]=key[j];x[2]=sp+0x20;x[3]=sp+0x1c;x[4]=root;x[5]=end-root;x[29]=sp+0x50;x[30]=call_pc[j]+4;
  U rc=dt_call(h,K(8700d6c),x,sp,call_pc[j]+4);
  if((uint32_t)rc!=1)continue;
  if(rd(h,size_pc[j],sp+0x1c,4)!=4){pair(h,panic_pc[j],sp,K(705b03d),line[j]);panic_call(h,panic_bl[j],message[j]);}
  U p=rd(h,ptr_pc[j],sp+0x20,8),v=rd(h,read_pc[j],p,4);wr(h,write_pc[j],K(ab2f990)+j*4,4,v);
 }
}
/* Actual bzero: vector stores retain8B beats. Action10 is the target DC ZVA
 * instruction, operand X3, not a successful memory allocator response.
 * Bus owns the explicit DCZID/EL profile and the64-byte atomic write check;
 * failed action result2 identifies a backing write fault,0 an unknown CPU. */
static void zero(H*h,U p,U n){
 if(n<128){while(n>=8){wr(h,K(7fc0cfc),p,8,0);p+=8;n-=8;}while(n){wr(h,K(7fc0d10),p++,1,0);n--;}return;}
 for(unsigned j=0;j<4;j++)pair(h,K(7fc0c20)+4*j,p+16*j,0,0);
 U q=(p+64)&~UINT64_C(63),end=p+n,remaining=end-(q+64);
 if(end>q+64)for(;;){(void)action(h,10,K(7fc0c48),q);q+=64;U old=remaining;remaining-=64;if(old<=64)break;}
 q+=remaining;for(unsigned j=0;j<4;j++)pair(h,K(7fc0c5c)+4*j,q+16*j,0,0);
}
/* libsptm_kvtophys linear-region branch. The other address domain retains
 * the actual87269D8 call into the unimplemented native page-table walker. */
static U kvtophys(H*h,U va,U out){
 if(!rd(h,K(87269a4),K(7ad6468),1))return 1;
 if(!out)return 2;
 U lower=rd(h,K(87269bc),K(7ad6490),8),upper=rd(h,K(87269c4),K(7ad6498),8);
 if(!(lower<=va&&upper>va)){(void)call(h,K(87269d8),K(8726880),K(87269dc),va);halt(h,4,K(87269dc),K(87269dc),0);}
 U countp=rd(h,K(8726a3c),K(7ad6470),8),n=rd(h,K(8726a40),countp,4);if(!n)return 4;
 U row=rd(h,K(8726a4c),K(7ad6478),8)+16;
 for(U j=0;j<n;j++,row+=24){U base=rd(h,K(8726a64),row-8,8);if(base>va)continue;U pages=rd(h,K(8726a70),row,4);if(base+(pages<<14)<=va)continue;
  U pa=rd(h,K(8726a80),row-16,8)+(va-base);wr(h,K(8726a90),out,8,pa);return 0;}
 return 4;
}
static U cpu_data(H*h,U cpu,U caller_sp){
 U sp=caller_sp-0x60,thread=action(h,8,K(814eccc),UINT64_C(0xd538d088));
 U data=rd(h,K(814ecd0),thread+0x1a0,8);wr(h,K(814ecd4),data+0x2d8,4,cpu);
 U offset=rd(h,K(814ecd8),thread+0x198,8),base=K(ab4b000)+offset,address=base+0x10;
 wr(h,K(814ecec),sp+0x28,8,0);U rc=kvtophys(h,address,sp+0x28);
 if(rc)goto panic;
 U pa=rd(h,K(814ed00),sp+0x28,8);wr(h,K(814ed04),base+0x810,8,pa);
 address=base+0x610;wr(h,K(814ed0c),sp+0x28,8,0);rc=kvtophys(h,address,sp+0x28);
 if(rc)goto panic;
 pa=rd(h,K(814ed20),sp+0x28,8);wr(h,K(814ed24),base+0x818,8,pa);
 U topo=rd(h,K(814ed2c),K(7a65250),8);U physical=rd(h,K(814ed38),topo+(U)(uint32_t)cpu*0x78+4,4);
 /* MOVKs replace all X16 halfwords with selector0x13, then this real tail B.
  * Its inherited LR is814ED40, not87274D8. */
 U id=(uint32_t)call(h,K(87274d4),K(a8c8cc4),K(814ed40),physical);
 wr(h,K(814ed40),base+0xcc8,2,id);U start=rd(h,K(814ed48),K(79d88d0),8);
 wr(h,K(814ed54),sp+0x28,8,0);rc=translate(h,start+(id<<15),sp+0x28,sp,K(814ed60));
 pa=rd(h,K(814ed60),sp+0x28,8);wr(h,K(814ed6c),base+8,8,rc?0:pa);
 U args=rd(h,K(814ed74),K(7ad54b0),8),cpus=rd(h,K(814ed78),args,8);wr(h,K(814ed80),base,8,cpus+(id<<14));return rc;
 panic:
 pair(h,K(814edb0),sp+0x10,K(7058f9c),0x1eda);pair(h,K(814edb4),sp,K(705967a),address);panic_call(h,K(814edc0),K(705964b));return 0;
}
static void run(H*h,U caller_sp,U ret){
 U sp=caller_sp-0x70;wr(h,K(814ca4c),K(79d88c0),4,0x275);wr(h,K(814ca58),K(79d88c4),4,0x3b00);
 U size=rd(h,K(814ca60),K(ab9bfb0),8);uint32_t npages=(uint32_t)(size>>14);
 U pv_size=((U)npages*8+0x3fff)&UINT64_C(0xfffffc000);pv_targets(h,sp);
 U ranges=rd(h,K(8727330),K(7ad64d0),8);wr(h,K(8727334),K(7a64c80),8,ranges);
 U count=rd(h,K(872733c),K(7ad64d8),4);wr(h,K(8727340),K(7a64c88),4,count);
 U start=(rd(h,K(814ca90),AVAIL,8)+1)&~UINT64_C(1);wr(h,K(814ca9c),AVAIL,8,start);
 wr(h,K(814caa0),sp+0x18,8,0);U rc=translate(h,start,sp+0x18,sp,K(814cab0));U va=rd(h,K(814cab0),sp+0x18,8);wr(h,K(814cac0),K(79d88a8),8,rc?0:va);
 U cursor=(rd(h,K(814cac4),AVAIL,8)+(U)npages*2+7)&~UINT64_C(7);wr(h,K(814cad4),AVAIL,8,cursor);
 wr(h,K(814cad8),sp+0x18,8,0);rc=translate(h,cursor,sp+0x18,sp,K(814cae4));va=rd(h,K(814cae4),sp+0x18,8);wr(h,K(814caf4),K(79d88b0),8,rc?0:va);
 cursor=rd(h,K(814caf8),AVAIL,8)+pv_size;U sum=cursor+0x3fff;if(sum<cursor)goto overflow;
 uint32_t leaf=((uint32_t)(size>>24))&UINT32_C(0xfffffffe);
 uint32_t rounded=(uint32_t)(((U)leaf*UINT32_C(0x6830d6e5))>>40)*0x275;
 U pages=((U)(uint32_t)(rounded+0x275)*UINT32_C(0x6830d6e5))>>40;
 U bytes=(uint32_t)((uint32_t)pages<<14);cursor=sum&~UINT64_C(0x3fff);wr(h,K(814cb38),AVAIL,8,cursor);
 wr(h,K(814cb3c),sp+0x18,8,0);rc=translate(h,cursor,sp+0x18,sp,K(814cb48));U root=rd(h,K(814cb48),sp+0x18,8);if(rc)root=0;
 cursor=rd(h,K(814cb54),AVAIL,8)+bytes;sum=cursor+0x3fff;if(sum<cursor)goto overflow;
 wr(h,K(814cb6c),AVAIL,8,sum&~UINT64_C(0x3fff));wr(h,K(814cb70),sp+0x18,8,0);
 rc=translate(h,start,sp+0x18,sp,K(814cb80));va=rd(h,K(814cb80),sp+0x18,8);U end=rd(h,K(814cb84),AVAIL,8);zero(h,rc?0:va,end-start);
 U per_page;
 if((U)rounded+0x275<UINT64_C(0x100000000)){
  U head=rd(h,K(814cbac),K(abea870),8);per_page=rd(h,K(814cbb0),K(79d88c0),4);U off=(U)(uint32_t)(per_page-1)*24;
  /* Target's do/while is deliberately kept, including strict writes if a
   * caller gives an extreme size that wraps its32-bit page count. */
  uint32_t remaining=(uint32_t)pages;do{wr(h,K(814cbc4),root+off,8,head);head=root;root+=0x4000;remaining--;}while(remaining);
  wr(h,K(814cbdc),K(abea870),8,root-0x4000);
 }else per_page=rd(h,K(814cba0),K(79d88c0),4);
 wr(h,K(814cbe8),K(abea878),4,(uint32_t)per_page*(uint32_t)pages);
 wr(h,K(814cbf8),K(abea888),8,0x11);wr(h,K(814cbfc),K(abea880),8,0);
 cursor=rd(h,K(814cc00),AVAIL,8);wr(h,K(814cc08),K(79d88d0),8,cursor);cursor+=0x50000;
 wr(h,K(814cc10),AVAIL,8,cursor);wr(h,K(814cc18),K(79d88d8),8,cursor);
 U thread=action(h,8,K(814cc1c),UINT64_C(0xd538d088)),cpu_data_ptr=rd(h,K(814cc20),thread+0x1a0,8);
 U cpu=(uint32_t)(int32_t)(int16_t)rd(h,K(814cc24),cpu_data_ptr,2);
 h->r->value=cpu_data(h,cpu,caller_sp);h->r->returned=1;h->r->stop=ret;return;
 overflow:
 pair(h,K(814cc58),sp,K(70ab6b3),0x1c1);panic_call(h,K(814cc64),K(70ab69a));
}
int vm_pmap_boot_data_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_boot_data_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(!setjmp(h.escape)){if(!x||entry!=K(814ca24))halt(&h,4,entry,entry,0);if(profile!=7)halt(&h,3,entry,profile,0);run(&h,sp,ret);}return(int)r->status;
}
