/* Real SPTM87334 boot allocator. Algorithm follows startup_memory/allocator.c;
 * every public access and dependency retains the actual firmware PC. */
#include "sptm_boot_allocate.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_allocate_result*r;service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;unsigned profile,nzcv_known;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static U pauth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))stop(h,3,pc,word,0);return out;}
static U call(H*h,U pc,U target,U a0,U a1,unsigned mask){h->x[0]=a0;h->x[1]=a1;h->x[30]=pc+4;h->known|=UINT64_C(0x40000003);service_table_call*q=&h->r->pending;*q=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={a0,a1},.defined_argument_mask=mask};service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,q,&r):0;if(!ok||r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);memset(q,0,sizeof(*q));return r.value;}
/* Repeated inline PA-to-VA code has one algorithm with distinct real PCs. */
typedef struct {U count,physical,pages,virtual_base,linear_base,linear_virtual,fallback;} Translation;
static U translate(H*h,U pa,U flags,const Translation*t){
 if(!(flags&0x100)){U base=rd(h,(h->base+t->linear_base),S(5bb40),8),va=rd(h,(h->base+t->linear_virtual),S(59220),8);return pa-base+va;}
 U count=rd(h,(h->base+t->count),S(a5a58),4);
 for (U i = 0; i < count; ++i) {
    U row = S(a5a60) + 24*i;
    U base = rd(h, h->base + t->physical, row, 8);
    if (pa < base) continue;
    U end = base + (rd(h, h->base + t->pages, row + 16, 4) << 14);
    if (pa >= end) continue;
    /* CMP end, PA is the last flags writer before the nested call. */
    U difference = end - pa;
    h->nzcv = ((difference >> 63) << 3) | 2 | (((end ^ pa) & (end ^ difference)) >> 63);
    h->nzcv_known = 1;
    return pa - base + rd(h, h->base + t->virtual_base, row + 8, 8);
 }
 return call(h,(h->base+t->fallback),S(8d558),pa,0,1);
}
static const Translation pool0={0x873d4,0x873f4,0x87400,0x87410,0x8772c,0x87734,0x87498};
static const Translation pool1={0x87450,0x87470,0x8747c,0x8748c,0x87748,0x87750,0x874b8};
static const Translation clear_page={0x87560,0x87580,0x8758c,0x8759c,0x87684,0x8768c,0x875a8};
static const Translation permission={0x875dc,0x875fc,0x87608,0x87618,0x876a0,0x876a8,0x87670};
static const Translation unmap={0x87628,0x87648,0x87654,0x87664,0x876bc,0x876c4,0x87524};
/* The allocation loop always calls bzero with exactly0x4000. This is the
 * original6BAC0 path, below the0x8000 DC ZVA threshold, with8B vector beats. */
static void zero_page(H*h,U p){
 /* Actual checked veneer6DCBC tail-Bs to6B9E0; the size is one16KiB
  * page, so the original vector path reaches6BB00 without DC ZVA. */
 U signed_lr=h->profile==8?pauth(h,17,S(6b9e0),UINT64_C(0xd503237f),S(875b8),h->sp):S(875b8);
 h->x[30]=signed_lr;h->x[0]=p;h->x[1]=0;h->known|=UINT64_C(0x40000003);

 for(unsigned j=0;j<4;j++)wr(h,S(6bac0),p+j*8,8,0);
 for(unsigned j=0;j<4;j++)wr(h,S(6bac4),p+32+j*8,8,0);
 U q=(p+64)&~UINT64_C(63),remaining=p+0x4000-(q+64);
 if(remaining)for(;;){for(unsigned j=0;j<4;j++)wr(h,S(6bae0),q+j*8,8,0);for(unsigned j=0;j<4;j++)wr(h,S(6bae4),q+32+j*8,8,0);q+=64;U old=remaining;remaining-=64;if(old<=64)break;}
 q+=remaining;for(unsigned j=0;j<4;j++)wr(h,S(6baf8),q+j*8,8,0);for(unsigned j=0;j<4;j++)wr(h,S(6bafc),q+32+j*8,8,0);
 if(h->profile==8){U next=pauth(h,18,S(6bb00),UINT64_C(0xd65f0fff),signed_lr,h->sp);if(next!=S(875b8))stop(h,4,next,next,0);}
}
static void panic(H*h,U sp,unsigned which){
 if(which==3){pair(h,S(87718),sp,S(cc20),0x800);(void)call(h,S(87724),S(94a44),S(cbf5),0,1);}
 else{U pc=which==0?S(87768):which==1?S(87780):S(87798),msg=which==0?S(cc3f):which==1?S(cc9c):S(ccd7);wr(h,pc,sp,8,S(cc85));(void)call(h,pc+12,which==2?S(94a44):S(94a84),msg,0,1);}
 stop(h,4,h->r->stop,h->r->missing,0);
}
static void run(H*h,U caller_sp,U ret){
 U*x=h->x;if(h->profile==8)x[30]=pauth(h,17,S(87334),UINT64_C(0xd503237f),x[30],caller_sp);
 U sp=caller_sp-0x80;h->sp=sp;for(unsigned i=0;i<6;i++){unsigned r=i==5?29:28-i*2;pair(h,S(8733c)+4*i,sp+0x20+16*i,x[r],x[r==29?30:r-1]);}
 x[29]=sp+0x70;x[22]=S(a53f8);
 U flags=rd(h,S(87360),S(a53f8),8);if(flags&0x800)panic(h,sp,3);
 x[20]=x[1];x[19]=x[0];
 uint32_t pool=(uint32_t)x[2],pages=(uint32_t)x[1],kind=(uint32_t)x[0],start,used;U counter;
 if(pool==2){start=(uint32_t)rd(h,S(87388),S(59200),4);counter=S(59204);used=(uint32_t)rd(h,S(87394),counter,4);start+=used;x[21]=start;}
 else if(pool<2){start=(uint32_t)rd(h,pool?S(87420):S(873a4),pool?S(59210):S(59208),4);counter=pool?S(59214):S(5920c);used=(uint32_t)rd(h,pool?S(87428):S(873ac),counter,4);start+=used;x[21]=start;
  U base=rd(h,pool?S(8743c):S(873c0),S(5bb40),8),last=base+((U)(uint32_t)(start+pages-1)<<14);flags=rd(h,pool?S(87444):S(873c8),S(a53f8),8);U va=translate(h,last,flags,pool?&pool1:&pool0),limit=pool?rd(h,S(874c0),S(59218),8):S(58000);if(va>=limit)panic(h,sp,pool);used=(uint32_t)rd(h,S(874d4),counter,4);
 }else{panic(h,sp,2);return;}
 x[21]=start;wr(h,S(874dc),counter,4,(uint32_t)(used+pages));uint32_t end=start+pages;x[23]=end;
 if(start<end){x[25]=S(5bb57)+(U)kind*0x38;x[26]=UINT64_C(0x0048000002000002)>>(kind&63);x[27]=S(59000);x[28]=S(a5000);wr(h,S(8751c),sp+0x18,8,start);
  for(U i=start;i<end;i++){x[21]=i;U metadata=rd(h,S(8753c),S(594e0),8)+16*i+2;wr(h,S(87544),metadata,1,kind);h->r->last_metadata=metadata;
   x[24]=i<<14;U pa=rd(h,S(8754c),S(5bb40),8)+x[24];flags=rd(h,S(87558),S(a53f8),8);U va=translate(h,pa,flags,&clear_page);h->r->virtual_address=va;x[0]=va;x[1]=0x4000;x[2]=UINT64_MAX;x[30]=S(875b8);h->known&=~UINT64_C(4);zero_page(h,va);
   flags=rd(h,S(875b8),S(a53f8),8);if(!(flags&0x100)){x[21]=i+1;continue;}
   U attribute=rd(h,S(875c0),S(5bb57)+(U)kind*0x38,1);x[20]=attribute;pa=rd(h,S(875c8),S(5bb40),8)+(i<<14);flags=rd(h,S(875d0),S(a53f8),8);unsigned restricted=(unsigned)((UINT64_C(0x0048000002000002)>>(kind&63))&1);va=translate(h,pa,flags,restricted?&unmap:&permission);
   (void)call(h,restricted?S(8752c):S(87678),restricted?S(8789c):S(877a8),va,restricted?1:attribute,3);x[21]=i+1;
  }
  start=(uint32_t)rd(h,S(876dc),sp+0x18,8);
 }
 U base=rd(h,S(876e4),S(5bb40),8);h->r->value=h->r->physical=x[0]=base+((U)start<<14);x[8]=base;x[9]=start;
 for(unsigned i=0;i<6;i++){U at=sp+0x70-i*16;unsigned first=i?18+i*2:29,second=i?first-1:30;U a=rd(h,S(876ec)+4*i,at,8),b=rd(h,S(876ec)+4*i,at+8,8);x[first]=a;x[second]=b;}
 h->sp=caller_sp;h->nzcv=6;h->nzcv_known=1;h->known=UINT64_C(0x7ff80301);
 U next=h->profile==8?pauth(h,18,S(87708),UINT64_C(0xd65f0fff),x[30],caller_sp):ret;
 if(next!=ret)stop(h,4,next,next,0);
 h->r->returned=1;h->r->stop=next;
}
static void execute_allocation(H *h, U entry, U ret) {
    if (setjmp(h->fault)) return;
    if (entry != S(87334)) stop(h, 4, entry, entry, 0);
    if (h->profile != 7 && h->profile != 8) stop(h, 3, entry, UINT64_C(0xd503237f), 8);
    run(h, h->sp, ret);
}
int vm_sptm_boot_allocate_state_at_reference(const mapper_bus*b,U base,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_allocate_result*r,sptm_boot_allocate_state*state){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile,.sp=sp,.known=UINT64_C(0x7ff80000)};if(input)memcpy(h.x,input,sizeof(h.x));
 execute_allocation(&h,entry,ret);
 if(state){memcpy(state->x,h.x,sizeof(h.x));state->known_mask=h.known;state->sp=h.sp;state->sp_known=1;state->nzcv=h.nzcv;state->nzcv_known=h.nzcv_known;}
 return(int)r->status;
}
int vm_sptm_boot_allocate_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_allocate_result*r){return vm_sptm_boot_allocate_state_at_reference(b,base,entry,x,sp,ret,profile,invoke,opaque,r,0);}
int vm_sptm_boot_allocate_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_allocate_result*r){return vm_sptm_boot_allocate_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);}
