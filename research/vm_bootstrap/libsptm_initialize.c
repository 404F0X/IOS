/* Actual21G93 AP libsptm_init@87268B0, called by arm_init@814F828.
 * Layout/algorithm basis: apfs_pageout/shared_metadata_readable.c:11..30;
 * exact LDP-before-STR order and PCs: owned_page_lifecycle.c:43..64.
 * Source fields are read from the recipient Bus, never from a saved LAB. */
#include "libsptm_initialize.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;libsptm_initialize_result*r;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,unsigned n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U initialize(H*h,U args){
 if(!args)return 2;
 for(unsigned i=0;i<5;i++){
  U pc=K(87268bc)+i*0x14;
  U first=rd(h,pc,args+8+i*16,8),second=rd(h,pc,args+16+i*16,8);
  wr(h,pc+4,K(7ad6470)+i*16,8,first);wr(h,pc+12,K(7ad6478)+i*16,8,second);
 }
 U count=rd(h,K(872691c),args+0x58,4);wr(h,K(8726924),K(7ad64c0),4,count);
 U first=rd(h,K(872692c),args+0x60,8),second=rd(h,K(872692c),args+0x68,8);
 wr(h,K(8726930),K(7ad64c8),8,first);wr(h,K(8726938),K(7ad64d0),8,second);
 count=rd(h,K(872693c),args+0x70,4);wr(h,K(8726944),K(7ad64d8),4,count);
 U version=rd(h,K(8726948),args,4);
 if(version>=3){
  first=rd(h,K(8726958),args+0x78,8);second=rd(h,K(8726958),args+0x80,8);
  wr(h,K(872695c),K(7ad64e0),8,first);wr(h,K(8726964),K(7ad64e8),8,second);
  count=rd(h,K(8726968),args+0x88,4);wr(h,K(8726970),K(7ad64f0),4,count);
 }
 wr(h,K(8726980),K(7ad6468),1,1);return 0;
}
int vm_libsptm_initialize_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,libsptm_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r};
 r->stop=entry==K(814f824)?K(814f82c):ret;
 if(!setjmp(h.escape)){
  if(!x)halt(&h,4,entry,entry,0);
  U args=x[0];
  if(entry==K(814f824)){
   /* arm_init retains the copied SPTMArgs in X20 across earlier calls. */
   args=x[20]+0xd0;
  }else if(entry!=K(87268b0))halt(&h,4,entry,entry,0);
  r->value=initialize(&h,args);r->returned=1;
 }
 /* This leaf has no private stack, PAC, MRS, allocator or nested call. */
 (void)sp;(void)profile;(void)invoke;(void)opaque;return(int)r->status;
}
