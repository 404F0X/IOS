/* Independent public arm_init/arm_vm_init equations on supplied bytes.
 * Preserved394-word check used an excluded PCIe-overlapping LAB inventory.
 * These equations do not provide/admit native BootArgs or physical DRAM.
 * arm_vm_support.py requires the missing source before any live entry. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*context;int(*read)(void*,U,void*,U);int(*write)(void*,U,const void*,U);}API;
typedef struct{U mem_size,gphys,virt,pages,pv_bytes,producer_fault,consumer_fault;}Result;
#define TRY(x) do{int rc=(x);if(rc)return rc;}while(0)
static int rd(API*a,U p,unsigned n,U*v){*v=0;return a->read(a->context,p,v,n);}
static int wr(API*a,U p,unsigned n,U v){return a->write(a->context,p,&v,n);}
int arm_vm_reference(API*a,U k,U source,U cap,Result*r){
 uint8_t args[0x480];TRY(a->read(a->context,source,args,sizeof args));
 U copy=k+0x79d89e8,n,actual;
 TRY(a->write(a->context,copy,args,sizeof args));TRY(wr(a,k+0x7a65650,8,copy));
 TRY(rd(a,copy+8,8,&r->virt));TRY(rd(a,copy+0x10,8,&r->gphys));
 TRY(wr(a,k+0x7a64ca0,8,r->virt));TRY(wr(a,k+0x7a93b30,8,r->gphys));
 TRY(rd(a,copy+0x18,8,&n));TRY(wr(a,k+0x79d90f0,8,n));
 r->mem_size=((n+r->gphys)&~0x3fffULL)-r->gphys;
 TRY(wr(a,k+0xab9bfb0,8,r->mem_size));TRY(wr(a,k+0x7a93b38,8,r->mem_size));
 TRY(rd(a,copy+0x478,8,&actual));if(!actual)actual=r->mem_size;
 TRY(wr(a,k+0xab8edf8,8,actual));
 if(cap&&r->mem_size>cap){r->mem_size=actual=cap;TRY(wr(a,k+0xab9bfb0,8,cap));}
 TRY(wr(a,k+0xaba1328,8,actual));
 U args_ptr;TRY(rd(a,k+0x7ad54b0,8,&args_ptr));r->producer_fault=args_ptr+8;
 return rd(a,r->producer_fault,8,&n);
}
int pmap_memory_consumer_reference(API*a,U k,Result*r){
 TRY(rd(a,k+0xab9bfb0,8,&r->mem_size));r->pages=r->mem_size>>14;
 r->pv_bytes=(0x3fff+((uint32_t)r->pages*8ULL))&0xfffffc000ULL;
 U guard;TRY(rd(a,k+0xab4d000,8,&guard));
 r->consumer_fault=k+0x7ad53f0;return rd(a,r->consumer_fault,4,&guard);
}
