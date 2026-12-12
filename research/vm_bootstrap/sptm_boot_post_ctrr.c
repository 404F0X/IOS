/* Structured actual post-CTRR caller; reuses the real descriptor/query bodies.
 * Source algorithm: startup_memory/boot_caller.c:sptm_boot_caller_layout_call.
 */
#include "sptm_boot_post_ctrr.h"
#include "sptm_boot_descriptor.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_post_ctrr_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;U base;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U address,U width){h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pending(H*h,U pc,U target,const U args[8],unsigned mask){
 service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(p->arguments,args,sizeof(p->arguments));
 service_table_callee_result child={.status=4,.stop=target,.missing=target};h->r->value=args[0];
 if(h->invoke)h->invoke(h->opaque,p,&child);
 halt(h,child.status?child.status:4,child.stop?child.stop:target,child.missing?child.missing:target,child.width);
}
static void descriptor(H*h,U x[31],U sp,U pc,U name,U kind,U pa,U pages){
 U child[31];memcpy(child,x,sizeof(child));child[0]=name;child[1]=kind;child[2]=pa;child[3]=pages;child[4]=0;child[30]=pc+4;
 sptm_boot_descriptor_result r;h->r->descriptor_calls++;
 vm_sptm_boot_descriptor_at_reference(h->b,h->base,S(883d4),child,sp,pc+4,h->profile,0,0,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;h->r->count=r.count;h->r->descriptor=r.descriptor;h->r->value=r.value;
 if(r.status){
  h->r->pending=r.pending;
  if(r.pending.target&&h->invoke){service_table_callee_result unknown={.status=4,.stop=r.pending.target,.missing=r.pending.target};h->invoke(h->opaque,&r.pending,&unknown);}
  halt(h,r.status,r.stop,r.missing,r.width);
 }
 h->r->descriptors_completed++;
}
int vm_sptm_boot_post_ctrr_at_reference(const mapper_bus*b,U image_base,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_post_ctrr_result*r){
 (void)ret;if(!r)return 4;memset(r,0,sizeof(*r));H state={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.base=image_base};H*h=&state;U x[31]={0};if(registers)memcpy(x,registers,sizeof(x));r->value=x[0];
 if(!setjmp(h->escape)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry!=S(74efc))halt(h,4,entry,entry,0);
  x[19]=S(58268);
  U size=get(h,S(74f04),S(58270),8),first=get(h,S(74f04),S(58278),8);r->first_avail=first;
  put(h,S(74f0c),S(a51a8),8,first);
  U physical=get(h,S(74f10),S(58268),8),pages=(size-first+physical+0x3fff)>>14;
  x[22]=S(a5000);x[23]=0x3fff;r->available_pages=(uint32_t)pages;
  descriptor(h,x,sp,S(74f38),S(6a60),0,first,pages);
  U child[31];memcpy(child,x,sizeof(child));child[0]=S(66fe);child[1]=1;child[30]=S(74f4c);
  sptm_debug_header_result q;r->queries++;
  vm_sptm_debug_header_at_reference(b,h->base,S(72858),child,sp,child[30],profile,invoke,opaque,&q);
  r->reads+=q.reads;r->writes+=q.writes;r->actions+=q.actions;r->value=q.value;
  if(q.status){r->pending=q.pending;halt(h,q.status,q.stop,q.missing,q.width);}
  U txm=get(h,S(74f4c),q.value,8);physical=get(h,S(74f50),S(58268),8);pages=(txm-physical+0x3fff)>>14;r->physical_slide_pages=(uint32_t)pages;
  descriptor(h,x,sp,S(74f70),S(6a6a),11,physical,pages);
  /* Real serialized single-PE LDSETL: retain read then committed write even
   * when old bit3 sends the caller to its diagnostic branch. */
  if(x[28]&7)halt(h,3,S(74f78),0xf8683388,0);
  U old=get(h,S(74f78),x[28],8);r->old_phase=old;put(h,S(74f78),x[28],8,old|8);
  if((uint32_t)old&8){
   put(h,S(74b08),sp+8,8,old);put(h,S(74b08),sp+16,8,8);put(h,S(74b0c),sp,8,S(cb91));
   U a[8]={S(cb43)};pending(h,S(74b18),S(94a84),a,1);
  }
  U a[8]={0};a[0]=get(h,S(74f80),x[21],8);a[1]=get(h,S(74f80),x[21]+8,8);
  a[2]=get(h,S(74f84),S(a51a8),8);a[3]=get(h,S(74f88),x[21]+0x10,8);
  memcpy(r->layout_arguments,a,sizeof(r->layout_arguments));pending(h,S(74f8c),S(88770),a,15);
 }
 return(int)r->status;
}

int vm_sptm_boot_post_ctrr_reference(const mapper_bus*b,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_post_ctrr_result*r){
 return vm_sptm_boot_post_ctrr_at_reference(b,UINT64_C(0xfffffff027000000),entry,registers,sp,ret,profile,invoke,opaque,r);
}
