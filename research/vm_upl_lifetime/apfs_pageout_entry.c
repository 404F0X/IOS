/* Target21G93 APFS A74492C entry and XNU vnode accessors. Ordinary UPL
 * algorithm was already recovered in apfs_pageout/pageout_prefix.c; this
 * adapter binds its first phase to precise PCs and same-Bus pointer fields. */
#include "apfs_pageout_entry.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;apfs_pageout_entry_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf j;U record,sp,ret;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U auth(H*h,U pc,U word,U p){if(!(h->profile&VFS_PAGEOUT_PAUTH_INACTIVE))halt(h,3,pc,word,8);return p;}
static U call(H*h,U pc,U target,const U a[8],unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.defined_argument_mask=mask,.return_pc=pc+4};memcpy(c->arguments,a,8*sizeof(U));h->r->calls++;
 service_table_callee_result v={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&v):0;
 if(!ok||v.status||!v.returned)halt(h,v.status?v.status:4,v.stop?v.stop:target,v.missing,v.width);
 memset(c,0,sizeof(*c));return v.value;
}
static void returned(H*h,U value){h->r->value=value;h->r->stop=h->ret;h->r->returned=1;}
static void run(H*h){
 apfs_pageout_entry_result*r=h->r;U p=h->record;
 U vnode=rd(h,K(a744954),p+8,8);r->vnode=vnode;
 U mount=rd(h,K(81d0fb4),vnode+0xd8,8);
 if(mount)mount=auth(h,K(81d0fc4),UINT64_C(0xdac11a30),mount);
 r->mount=mount;
 U volume=rd(h,K(81cff50),mount+0x8f8,8);r->volume=volume;
 vnode=rd(h,K(a744964),p+8,8);
 U node=rd(h,K(81d10b4),vnode+0xe0,8);r->fsnode=node;
 /* Actual scratch slots are live call arguments later in the full method. */
 wr(h,K(a744970),h->sp+0x108,8,0);wr(h,K(a744970),h->sp+0x110,8,0);
 wr(h,K(a744974),h->sp+0x100,8,0);
 r->initial_flags=rd(h,K(a744978),node+0x98,8);
 vnode=rd(h,K(a74497c),p+8,8);(void)rd(h,K(a74497c),p+0x10,8);
 U tracer=rd(h,K(a744980),volume+0x2170,8);
 if(tracer){
  U object=rd(h,K(a744988),tracer+0x208,8);
  if(object){
   U table=rd(h,K(a744990),object,8);table=auth(h,K(a74499c),UINT64_C(0xdac11a30),table);
   U target=rd(h,K(a7449a0),table+0xb8,8);target=auth(h,K(a7449b4),UINT64_C(0xd73f0911),target);
   U a[8]={object,1};(void)call(h,K(a7449b4),target,a,3);
  }
 }
 if(rd(h,K(a7449b8),volume+0x354,4)){returned(h,30);return;}
 U flags=rd(h,K(a7449c0),node+0x98,8);
 if(flags&UINT64_C(0xc00000000000)){returned(h,30);return;}
 vnode=rd(h,K(a7449f4),p+8,8);U special=rd(h,K(a7449f8),volume+0x3e0,8);
 if(vnode==special){halt(h,4,K(a745004),K(a745004),0);}
 if(flags&(UINT64_C(1)<<39)){returned(h,1);return;}
 if(rd(h,K(a744a08),node+0x69,1)&8){returned(h,45);return;}
 if(flags&(UINT64_C(1)<<37)){
  wr(h,K(a744aec),h->sp,8,K(7968f7b));wr(h,K(a744aec),h->sp+8,8,0x3527);
  wr(h,K(a744af0),h->sp+0x10,8,volume+0x21f0);
  U a[8]={K(7968f24)};(void)call(h,K(a744afc),K(a737ec4),a,1);
  halt(h,4,K(a744b00),K(a744b00),0);
 }
 U a[8]={vnode};(void)call(h,K(a744a18),K(81d1134),a,1);
 halt(h,4,K(a744a1c),K(a744a1c),0);
}
int apfs_pageout_entry_reference(const mapper_bus*b,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,apfs_pageout_entry_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.sp=sp-0x180,.ret=ret};r->sp=h.sp;
 if(setjmp(h.j))return(int)r->status;
 if(!x)halt(&h,4,K(a74492c),0,0);
 if(!(profile&VFS_PAGEOUT_OPAQUE_RETURN))halt(&h,3,K(a74492c),UINT64_C(0xd503237f),0);
 h.record=x[0];r->argument_record=x[0];run(&h);return(int)r->status;
}
