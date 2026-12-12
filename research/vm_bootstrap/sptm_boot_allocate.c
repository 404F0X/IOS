/* Real SPTM87334 boot allocator. Algorithm follows startup_memory/allocator.c;
 * every public access and dependency retains the actual firmware PC. */
#include "sptm_boot_allocate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_allocate_result*r;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static U call(H*h,U pc,U target,U a0,U a1,unsigned mask){service_table_call*q=&h->r->pending;*q=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={a0,a1},.defined_argument_mask=mask};service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,q,&r):0;if(!ok||r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);memset(q,0,sizeof(*q));return r.value;}
/* Repeated inline PA-to-VA code has one algorithm with distinct real PCs. */
typedef struct {U count,physical,pages,virtual_base,linear_base,linear_virtual,fallback;} Translation;
static U translate(H*h,U pa,U flags,const Translation*t){
 if(!(flags&0x100)){U base=rd(h,t->linear_base,S(5bb40),8),va=rd(h,t->linear_virtual,S(59220),8);return pa-base+va;}
 U count=rd(h,t->count,S(a5a58),4);
 for(U i=0;i<count;i++){U row=S(a5a60)+24*i,base=rd(h,t->physical,row,8);if(pa<base)continue;U pages=rd(h,t->pages,row+16,4);if(pa>=base+(pages<<14))continue;return pa-base+rd(h,t->virtual_base,row+8,8);}
 return call(h,t->fallback,S(8d558),pa,0,1);
}
static const Translation pool0={S(873d4),S(873f4),S(87400),S(87410),S(8772c),S(87734),S(87498)};
static const Translation pool1={S(87450),S(87470),S(8747c),S(8748c),S(87748),S(87750),S(874b8)};
static const Translation clear_page={S(87560),S(87580),S(8758c),S(8759c),S(87684),S(8768c),S(875a8)};
static const Translation permission={S(875dc),S(875fc),S(87608),S(87618),S(876a0),S(876a8),S(87670)};
static const Translation unmap={S(87628),S(87648),S(87654),S(87664),S(876bc),S(876c4),S(87524)};
/* The allocation loop always calls bzero with exactly0x4000. This is the
 * original6BAC0 path, below the0x8000 DC ZVA threshold, with8B vector beats. */
static void zero_page(H*h,U p){
 for(unsigned j=0;j<4;j++)wr(h,S(6bac0),p+j*8,8,0);
 for(unsigned j=0;j<4;j++)wr(h,S(6bac4),p+32+j*8,8,0);
 U q=(p+64)&~UINT64_C(63),remaining=p+0x4000-(q+64);
 if(remaining)for(;;){for(unsigned j=0;j<4;j++)wr(h,S(6bae0),q+j*8,8,0);for(unsigned j=0;j<4;j++)wr(h,S(6bae4),q+32+j*8,8,0);q+=64;U old=remaining;remaining-=64;if(old<=64)break;}
 q+=remaining;for(unsigned j=0;j<4;j++)wr(h,S(6baf8),q+j*8,8,0);for(unsigned j=0;j<4;j++)wr(h,S(6bafc),q+32+j*8,8,0);
}
static void panic(H*h,U sp,unsigned which){
 if(which==3){pair(h,S(87718),sp,S(cc20),0x800);(void)call(h,S(87724),S(94a44),S(cbf5),0,1);}
 else{U pc=which==0?S(87768):which==1?S(87780):S(87798),msg=which==0?S(cc3f):which==1?S(cc9c):S(ccd7);wr(h,pc,sp,8,S(cc85));(void)call(h,pc+12,which==2?S(94a44):S(94a84),msg,0,1);}
 stop(h,4,h->r->stop,h->r->missing,0);
}
static void run(H*h,const U x[31],U caller_sp,U ret){
 U sp=caller_sp-0x80;for(unsigned i=0;i<6;i++){unsigned r=i==5?29:28-i*2;pair(h,S(8733c)+4*i,sp+0x20+16*i,x[r],x[r==29?30:r-1]);}
 U flags=rd(h,S(87360),S(a53f8),8);if(flags&0x800)panic(h,sp,3);
 uint32_t pool=(uint32_t)x[2],pages=(uint32_t)x[1],kind=(uint32_t)x[0],start,used;U counter;
 if(pool==2){start=(uint32_t)rd(h,S(87388),S(59200),4);counter=S(59204);used=(uint32_t)rd(h,S(87394),counter,4);start+=used;}
 else if(pool<2){start=(uint32_t)rd(h,pool?S(87420):S(873a4),pool?S(59210):S(59208),4);counter=pool?S(59214):S(5920c);used=(uint32_t)rd(h,pool?S(87428):S(873ac),counter,4);start+=used;
  U base=rd(h,pool?S(8743c):S(873c0),S(5bb40),8),last=base+((U)(uint32_t)(start+pages-1)<<14);flags=rd(h,pool?S(87444):S(873c8),S(a53f8),8);U va=translate(h,last,flags,pool?&pool1:&pool0),limit=pool?rd(h,S(874c0),S(59218),8):S(58000);if(va>=limit)panic(h,sp,pool);used=(uint32_t)rd(h,S(874d4),counter,4);
 }else{panic(h,sp,2);return;}
 wr(h,S(874dc),counter,4,(uint32_t)(used+pages));uint32_t end=start+pages;
 if(start<end){wr(h,S(8751c),sp+0x18,8,start);
  for(U i=start;i<end;i++){U metadata=rd(h,S(8753c),S(594e0),8)+16*i+2;wr(h,S(87544),metadata,1,kind);h->r->last_metadata=metadata;
   U pa=rd(h,S(8754c),S(5bb40),8)+(i<<14);flags=rd(h,S(87558),S(a53f8),8);U va=translate(h,pa,flags,&clear_page);h->r->virtual_address=va;zero_page(h,va);
   flags=rd(h,S(875b8),S(a53f8),8);if(!(flags&0x100))continue;
   U attribute=rd(h,S(875c0),S(5bb57)+(U)kind*0x38,1);pa=rd(h,S(875c8),S(5bb40),8)+(i<<14);flags=rd(h,S(875d0),S(a53f8),8);unsigned restricted=(unsigned)((UINT64_C(0x0048000002000002)>>(x[0]&63))&1);va=translate(h,pa,flags,restricted?&unmap:&permission);
   (void)call(h,restricted?S(8752c):S(87678),restricted?S(8789c):S(877a8),va,restricted?1:attribute,3);
  }
  start=(uint32_t)rd(h,S(876dc),sp+0x18,8);
 }
 U base=rd(h,S(876e4),S(5bb40),8);h->r->value=h->r->physical=base+((U)start<<14);
 for(unsigned i=0;i<6;i++){U at=sp+0x70-i*16;(void)rd(h,S(876ec)+4*i,at,8);(void)rd(h,S(876ec)+4*i,at+8,8);}
 h->r->returned=1;h->r->stop=ret;
}
int vm_sptm_boot_allocate_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_allocate_result*r){
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque};if(setjmp(h.fault))return(int)r->status;if(entry!=S(87334))stop(&h,4,entry,entry,0);if(profile!=7)stop(&h,3,entry,UINT64_C(0xd503237f),8);run(&h,x,sp,ret);return(int)r->status;
}
