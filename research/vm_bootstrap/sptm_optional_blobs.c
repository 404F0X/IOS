/* Six actual optional-property consumers in the SPTM73638 main caller.
 * The original compiler emitted the same structured append operation six
 * times. Per-property PCs retain that order, including partial publication.
 * Property traversal and strcmp use the existing independent readable C. */
#include "sptm_optional_blobs.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {
 const mapper_bus *bus;
 sptm_optional_blobs_result *r;
 service_table_invoke_fn invoke;
 void *opaque;
 unsigned profile;
 jmp_buf escape;
} H;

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
static U property(H *h,const U caller[31],U sp,U pc,U node,U name,U out,U sizeout,U base,U size){
 U x[31];memcpy(x,caller,sizeof(x));
 x[0]=node;x[1]=name;x[2]=out;x[3]=sizeout;x[4]=base;x[5]=size;
 x[19]=name;x[30]=pc+4;
 sptm_debug_header_result child;
 h->r->queries++;
 vm_sptm_debug_header_reference(h->bus,S(726a0),x,sp,pc+4,h->profile,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
 if(child.status){
  h->r->pending=child.pending;h->r->value=child.value;
  halt(h,child.status,child.stop,child.missing,child.width);
 }
 h->r->value=child.value;
 return child.value;
}

static void optional(H *h,const U x[31],U sp,U pc,U name){
 U node=get(h,pc,x[22]+0x6f8,8);
 if(!node)pending(h,S(75178),S(94a84),S(6b1e));
 U out=x[29]-0x58,sizeout=sp+0x60;
 put(h,pc+8,out,8,0);put(h,pc+0xc,sizeout,4,0);
 U wrapper=get(h,pc+0x10,x[20]+0x9a0,8);
 U base=get(h,pc+0x14,wrapper,8),size=get(h,pc+0x14,wrapper+8,8);
 U rc=property(h,x,sp,pc+0x2c,node,name,out,sizeout,base,size);
 if((unsigned)rc!=1){h->r->skipped++;return;}
 U bytes=get(h,pc+0x38,sizeout,4);
 if(bytes!=16){
  pair(h,S(75184),sp+8,name,bytes);put(h,S(75188),sp,8,S(6b5e));
  pending(h,S(75194),S(94a84),S(8146));
 }
 U payload=get(h,pc+0x44,out,8);
 if(!payload){h->r->skipped++;return;}
 U physical=get(h,pc+0x4c,payload,8),length=get(h,pc+0x4c,payload+8,8);
 U phase=get(h,pc+0x50,x[28],8);
 if(phase&0x80){
  pair(h,S(75148),sp,S(cc20),0x80);
  pending(h,S(75154),S(94a44),S(cbf5));
 }
 /* ADD wraps at64 bits; the CBZ and eventual store use only W9. */
 uint32_t pages=(uint32_t)((length+UINT64_C(0x3fff))>>14);
 if(!pages){h->r->skipped++;return;}
 U count=get(h,pc+0x6c,S(a5410),4);h->r->count=count;
 if(count>=40){
  put(h,S(75160),sp,8,S(cfd6));
  pending(h,S(7516c),S(94a84),S(d012));
 }
 put(h,pc+0x7c,S(a5410),4,count+1);h->r->count=count+1;
 U row=S(a5418)+count*40;h->r->descriptor=row;
 put(h,pc+0x90,row,8,name);put(h,pc+0x98,row+8,1,11);
 put(h,pc+0x9c,row+0x10,8,physical);put(h,pc+0xa0,row+0x20,4,pages);
 put(h,pc+0xa8,row+0x24,1,2);h->r->appended++;
}

int vm_sptm_optional_blobs_reference(const mapper_bus *bus,U entry,
 const U registers[31],U sp,U return_pc,unsigned profile,
 service_table_invoke_fn invoke,void *opaque,sptm_optional_blobs_result *r){
 (void)return_pc;if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.bus=bus,.r=r,.invoke=invoke,.opaque=opaque,.profile=profile};
 U x[31]={0};if(registers)memcpy(x,registers,sizeof(x));r->value=x[0];
 if(!setjmp(h.escape)){
  if(profile!=7)halt(&h,3,entry,profile,0);
  if(entry!=S(74664))halt(&h,4,entry,entry,0);
  static const U names[]={S(69e4),S(69ef),S(69f5),S(6a00),S(6a07),S(6705)};
  for(unsigned i=0;i<6;i++)optional(&h,x,sp,S(74664)+i*0xac,names[i]);
  r->stop=S(74a6c);
 }
 return (int)r->status;
}
