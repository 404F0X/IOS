/* Actual73914 workspace endpoint checks and sixteen-property order validator.
 * Required/optional property queries use the existing readable target C.
 * No table pointer or workspace output is installed by this implementation. */
#include "sptm_boot_range_order.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {
 const mapper_bus *bus;sptm_boot_range_order_result *r;
 service_table_invoke_fn invoke;void *opaque;unsigned profile;U base;jmp_buf escape;
} H;
static void halt(H*h,unsigned status,U pc,U address,U width){
 h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);
}
static U get(H*h,U pc,U address,unsigned width){
 U value=0;if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,address,width,&value))halt(h,1,pc,address,width);
 h->r->reads++;return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void put(H*h,U pc,U address,unsigned width,U value){
 if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
 if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,address,width,value))halt(h,2,pc,address,width);
 h->r->writes++;
}
static void pair(H*h,U pc,U address,U a,U b){put(h,pc,address,8,a);put(h,pc,address+8,8,b);}
static void pending(H*h,U pc,U target,U arg){
 service_table_call*p=&h->r->pending;
 *p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={arg},.defined_argument_mask=1};h->r->value=arg;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,p,&r);
 halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
}
static U required(H*h,U x[31],U sp,U pc,U name,unsigned flag){
 x[0]=name;x[1]=flag;x[30]=pc+4;h->r->queries++;sptm_debug_header_result child;
 vm_sptm_debug_header_at_reference(h->bus,h->base,S(72858),x,sp,pc+4,h->profile,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;h->r->value=child.value;
 if(child.status||!child.returned){h->r->pending=child.pending;halt(h,child.status?child.status:4,child.stop,child.missing,child.width);}
 return child.value;
}
static void range_panic(H*h,U sp,unsigned index){
 static const unsigned labels[]={0x6e00,0xe896,0x6e19,0x6e31,0x6e49};
 pair(h,S(74aec),sp,S(6d62),h->base+labels[index]);pending(h,S(74af8),S(94a84),S(6dd7));
}
static int outside(U value,U lower,U upper){return value<lower||value>=upper;}
static void validate(H*h,U x[31],U sp){
 U p=required(h,x,sp,S(73920),S(66f4),1);
 U lower=get(h,S(73924),p,8);x[19]=lower;
 p=required(h,x,sp,S(73934),S(677f),1);
 U first=get(h,S(73938),x[26]+0x820,8);
 U virt=get(h,S(7393c),x[21],8),phys=get(h,S(7393c),x[21]+8,8);
 if(first-virt+phys<lower)range_panic(h,sp,0);
 U rs=get(h,S(73950),p,8),bytes=get(h,S(73950),p+8,8),upper=rs+bytes;
 if(first-virt+phys>=upper)range_panic(h,sp,0);
 U bias=phys+~virt;
 if(outside(first+bias+8,lower,upper))range_panic(h,sp,0);
 U next=get(h,S(73980),x[25]+0x4e8,8);
 if(outside(next-virt+phys,lower,upper)||outside(next+bias+8,lower,upper))range_panic(h,sp,1);
 next=get(h,S(739b4),x[24]+0xaf0,8);
 if(outside(next-virt+phys,lower,upper)||outside(next+bias+0x180,lower,upper))range_panic(h,sp,2);
 next=get(h,S(739e8),x[23]+0x250,8);
 if(outside(next-virt+phys,lower,upper)||outside(next+bias+1,lower,upper))range_panic(h,sp,3);
 next=get(h,S(73a1c),x[22]+0x218,8);
 if(outside(next-virt+phys-1,lower,upper)||outside(next+bias,lower,upper))range_panic(h,sp,4);

 U previous_name=0,previous_end=0,name=S(66fe),table=S(58710);
 const U optional_mask=0xc30;
 for(unsigned i=0;i<16;i++){
  h->r->order_index=i;unsigned opt=(unsigned)((optional_mask>>i)&1);
  x[19]=name;x[22]=previous_name;x[23]=previous_end;x[24]=i;x[25]=optional_mask;x[26]=table;x[27]=optional_mask>>i;
  p=required(h,x,sp,S(73a9c),name,!opt);
  /* The target unconditionally dereferences even an optional missing lookup.
   * Only a present property whose PA is UINT64_MAX takes the skip branch. */
  U begin=get(h,S(73aa0),p,8);
  if(opt&&begin==UINT64_MAX){h->r->skipped++;}
  else{
   U length=get(h,S(73ab0),p+8,8),end=begin+length;
   if(!begin||begin==UINT64_MAX||!end||end==UINT64_MAX){
    pair(h,S(73b14),sp+0x10,begin,end);pair(h,S(73b18),sp,S(6e97),name);
    pending(h,S(73b24),S(94a84),S(6e61));
   }
   if(previous_name&&begin!=previous_end){
    pair(h,S(73ad8),sp+0x20,previous_name,previous_end);
    pair(h,S(73ae4),sp+0x10,begin,end);pair(h,S(73ae8),sp,S(6e97),name);
    pending(h,S(73af4),S(94a84),S(6ead));
   }
   previous_name=name;previous_end=end;h->r->checked++;
   h->r->previous_name=previous_name;h->r->previous_end=previous_end;
  }
  /* The final iteration also retires this otherwise unused table load. */
  name=get(h,S(73a80),table,8);table+=16;
 }
 /* Actual73A74/78/7C/80 execute even on the final accepted pair.
  * X19 is the final otherwise-unused loaded word; X26 postincrements. */
 x[19]=name;x[22]=previous_name;x[23]=previous_end;x[24]=16;x[26]=table;
 h->r->order_index=16;h->r->stop=S(73b4c);
}
static void fixup_node(H*h,const U x[31],U sp){
 U slot=x[14],raw=get(h,S(737dc),slot,8);h->r->fixup_slot=slot;
 if((unsigned)x[10]!=7)halt(h,4,S(737e4),S(737e4),0);
 if(raw&(UINT64_C(1)<<62)){
  put(h,S(73afc),sp,8,1);pending(h,S(73b08),S(94a84),S(6bac));
 }
 if(raw>>63)halt(h,4,S(7383c),S(7383c),0);
 U value=x[13]+(raw&UINT64_C(0x7ffffffffff))+((raw<<13)&UINT64_C(0xff00000000000000));
 put(h,S(7382c),slot,8,value);h->r->fixup_value=value;h->r->value=value;h->r->stop=S(73830);
}
int vm_sptm_boot_range_order_state_at_reference(const mapper_bus*bus,U image_base,U entry,const U input[31],U input_known_mask,U sp,U return_pc,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_range_order_state*state,sptm_boot_range_order_result*r){
 (void)return_pc;if(state)memset(state,0,sizeof(*state));if(!r)return 4;memset(r,0,sizeof(*r));H storage={.bus=bus,.r=r,.invoke=invoke,.opaque=opaque,.profile=profile,.base=image_base};H*h=&storage;
 U x[31]={0};if(input)memcpy(x,input,sizeof(x));r->value=x[0];
 if(!setjmp(h->escape)){
  if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry==S(737dc))fixup_node(h,x,sp);
  else if(entry==S(73914))validate(h,x,sp);
  else halt(h,4,entry,entry,0);
 }
 if(state&&!r->status&&entry==S(73914)&&r->stop==S(73b4c)){
  memcpy(state->x,x,sizeof(state->x));state->sp=sp;state->pc=r->stop;
  state->known_mask=(input_known_mask&((UINT64_C(1)<<20)|(UINT64_C(1)<<21)|(UINT64_C(1)<<28)|(UINT64_C(1)<<29)))|(UINT64_C(1)<<19)|(UINT64_C(0x3f)<<22);
 }
 return(int)r->status;
}
int vm_sptm_boot_range_order_at_reference(const mapper_bus*bus,U image_base,U entry,const U input[31],U sp,U return_pc,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_range_order_result*r){
 return vm_sptm_boot_range_order_state_at_reference(bus,image_base,entry,input,0,sp,return_pc,profile,invoke,opaque,0,r);
}

int vm_sptm_boot_range_order_reference(const mapper_bus*bus,U entry,const U input[31],U sp,U return_pc,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_range_order_result*r){
 return vm_sptm_boot_range_order_at_reference(bus,UINT64_C(0xfffffff027000000),entry,input,sp,return_pc,profile,invoke,opaque,r);
}
