/* Actual883D4..884C8 bootstrap descriptor publisher. Source algorithm:
 * startup_memory/boot_caller.c, completed with the bound target guards/X4. */
#include "sptm_boot_descriptor.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_descriptor_result*r;U base,ret;unsigned profile;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U address,U width){h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void pending(H*h,U pc,U target,U arg){service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={arg},.defined_argument_mask=1};h->r->value=arg;halt(h,4,target,target,0);}
static U pauth(H*h,unsigned kind,U pc,U word,U value,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))halt(h,3,pc,word,0);return out;}
static void publish(H*h,U x[31],U caller_sp){
 if(h->profile==8)x[30]=pauth(h,17,S(883d4),UINT64_C(0xd503237f),x[30],caller_sp);
 U sp=caller_sp-0x20;pair(h,S(883dc),sp+0x10,x[29],x[30]);U phase=get(h,S(883ec),S(a53f8),8);
 if(phase&0x80){pair(h,S(88460),sp,S(cc20),0x80);pending(h,S(8846c),S(94a44),S(cbf5));}
 uint32_t pages=(uint32_t)x[3],kind=(uint32_t)x[1];
 if(!pages){if(!(x[4]&2))pending(h,S(884c4),S(94a84),S(cf9d));}
 else{
  if(!x[0]){put(h,S(88478),sp,8,S(cfd6));pending(h,S(88484),S(94a84),S(cfc5));}
  if(kind>=0x37){pair(h,S(88494),sp,S(cfd6),kind);pending(h,S(884a0),S(94a84),S(cff4));}
  U count=get(h,S(88408),S(a5410),4);h->r->count=count;
  if(count>=40){put(h,S(884ac),sp,8,S(cfd6));pending(h,S(884b8),S(94a84),S(d012));}
  put(h,S(88418),S(a5410),4,count+1);h->r->count=count+1;
  U row=S(a5418)+count*40;h->r->descriptor=row;
  put(h,S(8842c),row,8,x[0]);put(h,S(88430),row+8,1,kind);
  put(h,S(88434),row+16,8,x[2]);put(h,S(88438),row+32,4,pages);put(h,S(8843c),row+36,1,x[4]);
 }
 (void)get(h,S(88448),sp+0x10,8);U saved=get(h,S(88448),sp+0x18,8);
 h->r->stop=h->profile==8?pauth(h,18,S(88450),UINT64_C(0xd65f0fff),saved,caller_sp):saved;
 if(h->profile==8&&h->r->stop!=h->ret)halt(h,4,h->r->stop,h->r->stop,0);
 h->r->value=x[0];h->r->returned=1;
}
int vm_sptm_boot_descriptor_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_descriptor_result*r){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H state={.b=b,.r=r,.base=base,.ret=ret,.profile=profile};H*h=&state;U frame[31]={0};if(x)memcpy(frame,x,sizeof(frame));r->value=frame[0];
 if(!setjmp(h->escape)){if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);if(entry!=S(883d4))halt(h,4,entry,entry,0);publish(h,frame,sp);}return(int)r->status;
}
int vm_sptm_boot_descriptor_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_descriptor_result*r){
 return vm_sptm_boot_descriptor_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
