/* Actual file-image descriptor production in the SPTM73638 main caller.
 * Repeated inline append operations are structured by their image metadata;
 * property traversal/strcmp and the actual BootKC-bx883D4 call use existing C.
 */
#include "sptm_boot_image_descriptors.h"
#include "sptm_debug_header.h"
#include "sptm_boot_descriptor.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {
 const mapper_bus *bus;
 sptm_boot_image_descriptors_result *r;
 service_table_invoke_fn invoke;
 void *opaque;
 unsigned profile;
 U base,signed_lr,nzcv;
 unsigned nzcv_known;
 jmp_buf escape;
} H;
typedef struct {U pc,name;unsigned kind,flags,form;} Image;

/* Child helpers execute on this same Bus. Capture the signed LR operand of
 * their outer RETAB; RETAB branches without replacing X30 with the branch PC. */
static int capture_read(void *opaque,U pc,U address,unsigned width,U *out){
 H *h=opaque;return h->bus&&h->bus->read&&h->bus->read(h->bus->opaque,pc,address,width,out);
}
static int capture_write(void *opaque,U pc,U address,unsigned width,U value){
 H *h=opaque;return h->bus&&h->bus->write&&h->bus->write(h->bus->opaque,pc,address,width,value);
}
static int capture_action(void *opaque,unsigned kind,U pc,U operand,U *out){
 H *h=opaque;int known=h->bus&&h->bus->action&&h->bus->action(h->bus->opaque,kind,pc,operand,out);
 if(known&&kind==18)h->signed_lr=operand;
 return known;
}
static void compare32(H *h,U a,U b){
 uint32_t left=(uint32_t)a,right=(uint32_t)b,value=left-right;
 h->nzcv=((U)(value>>31)<<3)|((U)(value==0)<<2)|((U)(left>=right)<<1)|
  (((left^right)&(left^value))>>31);h->nzcv_known=1;
}

static void halt(H *h,unsigned status,U pc,U address,U width){
 h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;
 longjmp(h->escape,1);
}
static U get(H *h,U pc,U address,unsigned width){
 U value=0;
 if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,address,width,&value))
  halt(h,1,pc,address,width);
 h->r->reads++;
 return width<8?value&((UINT64_C(1)<<(8*width))-1):value;
}
static void put(H *h,U pc,U address,unsigned width,U value){
 if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
 if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,address,width,value))
  halt(h,2,pc,address,width);
 h->r->writes++;
}
static void pair(H *h,U pc,U address,U first,U second){
 put(h,pc,address,8,first);put(h,pc,address+8,8,second);
}
static void pending(H *h,U pc,U target,U argument){
 service_table_call *p=&h->r->pending;
 *p=(service_table_call){.pc=pc,.target=target,.arguments={argument},
  .defined_argument_mask=1,.return_pc=pc+4};
 h->r->value=argument;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};
 if(h->invoke)h->invoke(h->opaque,p,&r);
 halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
}
static void phase_guard(H *h,U phase,U sp){
 if(phase&0x80){
  pair(h,S(75148),sp,S(cc20),0x80);
  pending(h,S(75154),S(94a44),S(cbf5));
 }
}
static U slot(H *h,U pc,U store_pc,U sp){
 U count=get(h,pc,S(a5410),4);h->r->count=count;compare32(h,count,40);
 if(count>=40){
  put(h,S(75160),sp,8,S(cfd6));
  pending(h,S(7516c),S(94a84),S(d012));
 }
 put(h,store_pc,S(a5410),4,count+1);h->r->count=count+1;
 h->r->descriptor=S(a5418)+count*40;return h->r->descriptor;
}
static U query(H *h,U x[31],U sp,U pc,U entry){
 sptm_debug_header_result child;x[30]=pc+4;h->signed_lr=x[30];
 mapper_bus capture={.opaque=h,.read=capture_read,.write=capture_write,.action=capture_action};
 vm_sptm_debug_header_at_reference(&capture,h->base,entry,x,sp,pc+4,h->profile,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
 h->r->value=child.value;
 if(child.status||!child.returned){
  h->r->pending=child.pending;
  halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
 }
 x[0]=child.value;x[30]=h->signed_lr;return child.value;
}
static U required(H *h,U x[31],U sp,U pc,U name){
 x[0]=name;x[1]=1;h->r->required_queries++;
 return query(h,x,sp,pc,S(72858));
}
static void image(H *h,U x[31],U sp,const Image *im){
 U pc=im->pc;x[19]=im->name;
 U payload=required(h,x,sp,pc+0x10,im->name);
 if(!payload){h->r->skipped++;return;}
 U physical=get(h,pc+0x18,payload,8),length=get(h,pc+0x18,payload+8,8);
 phase_guard(h,get(h,pc+0x1c,x[28],8),sp);
 uint32_t pages=(uint32_t)((length+UINT64_C(0x3fff))>>14);
 if(!pages)pending(h,S(74aa8),S(94a84),S(cf9d));
 U row=slot(h,pc+0x38,pc+0x48,sp);
 put(h,pc+0x5c,row,8,im->name);
 unsigned adjustment=im->form==2?4:0;
 put(h,pc+0x64-adjustment,row+8,1,im->kind);
 put(h,pc+0x68-adjustment,row+0x10,8,physical);
 put(h,pc+0x6c-adjustment,row+0x20,4,pages);
 put(h,pc+(im->form?0x70:0x74),row+0x24,1,im->flags);
 h->r->appended++;
}
static void bootkc_bx(H *h,U x[31],U sp){
 x[19]=get(h,S(74164),S(58221),1);
 U payload=required(h,x,sp,S(74174),S(6997));
 if(!payload){h->r->skipped++;return;}
 U physical=get(h,S(7417c),payload,8),length=get(h,S(7417c),payload+8,8);
 x[0]=S(6997);x[1]=x[19];x[2]=physical;
 x[3]=(length+UINT64_C(0x3fff))>>14;x[4]=0x41;x[30]=S(741a0);
 sptm_boot_descriptor_result child;
 mapper_bus capture={.opaque=h,.read=capture_read,.write=capture_write,.action=capture_action};
 vm_sptm_boot_descriptor_at_reference(&capture,h->base,S(883d4),x,sp,S(741a0),h->profile,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
 h->r->value=child.value;h->r->count=child.count;h->r->descriptor=child.descriptor;
 if(child.status||!child.returned){
  h->r->pending=child.pending;
  halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
 }
 x[30]=h->signed_lr;
 h->r->appended++;
}
static void optional(H *h,U x[31],U sp,U pc,U name,unsigned kind,unsigned flags){
 U node=get(h,pc,x[22]+0x6f8,8);
 if(!node)pending(h,S(75178),S(94a84),S(6b1e));
 U out=x[29]-0x58,sizeout=sp+0x60;
 put(h,pc+8,out,8,0);put(h,pc+0xc,sizeout,4,0);
 U wrapper=get(h,pc+0x10,x[20]+0x9a0,8);
 U base=get(h,pc+0x14,wrapper,8),bytes=get(h,pc+0x14,wrapper+8,8);
 x[0]=node;x[1]=name;x[2]=out;x[3]=sizeout;x[4]=base;x[5]=bytes;x[19]=name;
 h->r->optional_queries++;U rc=query(h,x,sp,pc+0x2c,S(726a0));
 compare32(h,rc,1);
 if((unsigned)rc!=1){h->r->skipped++;return;}
 U size=get(h,pc+0x38,sizeout,4);
 compare32(h,size,16);
 if(size!=16){
  pair(h,S(75184),sp+8,name,size);put(h,S(75188),sp,8,S(6b5e));
  pending(h,S(75194),S(94a84),S(8146));
 }
 U payload=get(h,pc+0x44,out,8);
 if(!payload){h->r->skipped++;return;}
 U physical=get(h,pc+0x4c,payload,8),length=get(h,pc+0x4c,payload+8,8);
 phase_guard(h,get(h,pc+0x50,x[28],8),sp);
 uint32_t pages=(uint32_t)((length+UINT64_C(0x3fff))>>14);
 if(!pages){h->r->skipped++;return;}
 U row=slot(h,pc+0x6c,pc+0x7c,sp);
 put(h,pc+0x90,row,8,name);put(h,pc+0x98,row+8,1,kind);
 put(h,pc+0x9c,row+0x10,8,physical);put(h,pc+0xa0,row+0x20,4,pages);
 put(h,pc+0xa8,row+0x24,1,flags);h->r->appended++;
}

int vm_sptm_boot_image_descriptors_state_at_reference(const mapper_bus *bus,U base,U entry,
 const U input[31],U sp,U return_pc,unsigned profile,
 service_table_invoke_fn invoke,void *opaque,sptm_boot_image_descriptors_result *r,sptm_boot_image_descriptors_state *state){
 (void)return_pc;if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H storage={.bus=bus,.r=r,.invoke=invoke,.opaque=opaque,.profile=profile,.base=base};H*h=&storage;
 U x[31]={0};if(input)memcpy(x,input,sizeof(x));r->value=x[0];
 if(!setjmp(h->escape)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry!=S(73b4c))halt(h,4,entry,entry,0);
  const Image before_bx[]={
   {S(73b4c),S(694e),11,0x20,0},{S(73bc4),S(66ec),2,0x28,1},
   {S(73c38),S(6959),4,0x21,0},{S(73cb0),S(6961),2,0x21,0},
   {S(73d28),S(6969),2,0x21,0},{S(73da0),S(66fe),33,0x48,0},
   {S(73e18),S(6971),33,0x41,0},{S(73e90),S(6978),5,0x41,0},
   {S(73f08),S(697f),33,0x41,0},{S(73f80),S(6986),33,0x41,0},
   {S(73ff8),S(66f4),11,0x48,0},{S(74070),S(677f),2,0x41,0},
   {S(740e8),S(698d),11,0x41,0}};
  const Image after_bx[]={
   {S(741a0),S(69a1),11,0x51,0},{S(74218),S(69ab),11,0x51,0},
   {S(74290),S(69b5),0,0x40,2}};
  for(unsigned i=0;i<sizeof(before_bx)/sizeof(before_bx[0]);i++)image(h,x,sp,&before_bx[i]);
  bootkc_bx(h,x,sp);
  for(unsigned i=0;i<sizeof(after_bx)/sizeof(after_bx[0]);i++)image(h,x,sp,&after_bx[i]);
  x[22]=S(58000); /* Actual74304 ADRP, before the five optional blocks. */
  const U names[]={S(69c0),S(69c7),S(69ce),S(69d5),S(69dc)};
  for(unsigned i=0;i<5;i++)optional(h,x,sp,S(74308)+i*0xac,names[i],i==4?11:51,i==4?2:6);
  r->stop=S(74664);
 }
 if(state&&!r->status){memcpy(state->x,x,sizeof(x));state->defined_mask=UINT64_C(0x7ff80001);state->sp=sp;state->nzcv=h->nzcv;state->nzcv_known=h->nzcv_known;state->signed_lr=h->signed_lr;state->x[30]=h->signed_lr;}
 return (int)r->status;
}

int vm_sptm_boot_image_descriptors_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_image_descriptors_result*r){
 return vm_sptm_boot_image_descriptors_state_at_reference(b,base,entry,x,sp,ret,profile,invoke,opaque,r,0);
}
int vm_sptm_boot_image_descriptors_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_image_descriptors_result*r){
 return vm_sptm_boot_image_descriptors_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
