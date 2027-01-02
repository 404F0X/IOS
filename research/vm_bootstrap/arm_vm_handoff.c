/* arm_init's real handoff copies followed by arm_vm_init physical bounds.
 * Software component ABI; no native boot or DRAM admission. */
#include "arm_vm_handoff.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;arm_vm_handoff_result*r;U sp,x[31];unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void read32(H*h,U pc,U a,U v[4]){v[0]=get(h,pc,a,8);v[1]=get(h,pc,a+8,8);v[2]=get(h,pc+4,a+16,8);v[3]=get(h,pc+4,a+24,8);}
static void write32(H*h,U pc,U a,const U v[4]){pair(h,pc,a,v[0],v[1]);pair(h,pc+4,a+16,v[2],v[3]);}
static U call(H*h,U pc,U target,U a0,U mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};c->arguments[0]=a0;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
/* Actual7FC0A50 nonoverlapping forward-copy path. Fixed copy sizes are480
 * and188; each LDP/STP callback retains its target PC and ordered8B beats. */
static void copy(H*h,U dst,U src,U n,U ret){
 U oldfp=h->x[29];h->sp-=0x10;pair(h,K(7fc0a54),h->sp,oldfp,ret);h->x[29]=h->sp;
 if(dst-src<n||n<64)halt(h,4,K(7fc0a64),K(7fc0a64),0);
 U a=(dst+32)&~UINT64_C(31),off=a-dst,first[4],current[4],last[4];
 read32(h,K(7fc0a7c),src,first);src+=off;read32(h,K(7fc0a8c),src,current);src+=32;n-=off;
 write32(h,K(7fc0a9c),dst,first);U remain=n-64;
 if(n>64)for(;;){write32(h,K(7fc0aac),a,current);a+=32;read32(h,K(7fc0ab8),src,current);src+=32;U before=remain;remain-=32;if(before<=32)break;}
 src+=remain;read32(h,K(7fc0ad0),src,last);write32(h,K(7fc0ad8),a,current);a+=remain;write32(h,K(7fc0ae4),a+32,last);
 h->x[29]=get(h,K(7fc0af0),h->sp,8);(void)get(h,K(7fc0af0),h->sp+8,8);h->sp+=0x10;
}
static void handoff(H*h){
 U src=h->x[20],sptm=h->x[21];copy(h,K(79d89e8),src,0x480,K(814f6f0));put(h,K(814f6f4),K(7a65650),8,K(79d89e8));
 copy(h,K(79d8e68),sptm,0x188,K(814f710));put(h,K(814f714),K(7ad54b0),8,K(79d8e68));
 U v=get(h,K(814f718),K(79d8f30),8);put(h,K(814f720),K(79d8ff0),8,v);
 v=get(h,K(814f724),K(79d8e80),8);put(h,K(814f72c),K(79d8948),8,v);h->r->value=K(79d8e68);h->r->stop=K(814f730);
}
/* Exact libsptm_phystokv: ready/count and each public24-byte row are read
 * from this Bus; no successful translation service or precomputed VA. */
static unsigned translate(H*h,U pa,U out){
 if(!get(h,K(8726c94),K(7ad6468),1))return 1;
 if(!out)return 2;
 U countp=get(h,K(8726ca4),K(7ad6470),8),n=get(h,K(8726ca8),countp,4);if(!n)return 4;
 U row=get(h,K(8726cb4),K(7ad6478),8)+8;
 for(U i=0;i<n;i++,row+=24){U base=get(h,K(8726ccc),row-8,8);if(base>pa)continue;U pages=get(h,K(8726cd8),row+8,4);if(base+(pages<<14)<=pa)continue;
  U va=get(h,K(8726ce8),row,8)+(pa-base);if(!va)return 4;put(h,K(8726cfc),out,8,va);return 0;}
 return 4;
}
static void memory_prefix(H*h){
 U cap=h->x[0],args=h->x[1],sp=h->sp-0xc0;h->sp=sp;
 for(unsigned j=0;j<5;j++)pair(h,K(814fee4)+j*4,sp+0x60+j*16,h->x[28-j*2],h->x[27-j*2]);
 pair(h,K(814fef8),sp+0xb0,h->x[29],h->x[30]);
 /* Last saved pair is X29/X30 rather than descending registers. */
 U virt=get(h,K(814ff00),args+8,8),phys=get(h,K(814ff00),args+0x10,8);put(h,K(814ff08),K(7a64ca0),8,virt);put(h,K(814ff10),K(7a93b30),8,phys);
 U size=get(h,K(814ff14),args+0x18,8);put(h,K(814ff1c),K(79d90f0),8,size);size=((size+phys)&~UINT64_C(0x3fff))-phys;
 put(h,K(814ff30),K(ab9bfb0),8,size);put(h,K(814ff38),K(7a93b38),8,size);
 U actual=get(h,K(814ff3c),args+0x478,8);if(!actual)actual=size;put(h,K(814ff4c),K(ab8edf8),8,actual);
 if(cap&&size>cap){size=actual=cap;put(h,K(814ff5c),K(ab9bfb0),8,size);}h->r->mem_size=size;put(h,K(814ff6c),K(aba1328),8,actual);
 if(size>=UINT64_C(0x47ffffffff)){U v=get(h,K(81515e4),K(ab9bfb0),8);pair(h,K(8151600),sp+8,K(705b5fb),0x66d);put(h,K(8151604),sp,8,v);(void)call(h,K(8151610),K(872d078),K(705b84e),1);halt(h,4,K(8151614),K(8151614),0);}
 U s=get(h,K(814ff84),K(7ad54b0),8),base=get(h,K(814ff88),s+8,8),end=get(h,K(814ff88),s+16,8);
 h->r->physmap_base=base;h->r->physmap_end=end;put(h,K(814ff90),K(7a65690),8,base);put(h,K(814ff98),K(7a9aa38),8,end);put(h,K(814ffa0),K(7a64c90),8,end);
 if(end>=K(9000000000)){U v=get(h,K(81515f0),K(ab9bfb0),8);pair(h,K(8151600),sp+8,K(705b5fb),0x67b);put(h,K(8151604),sp,8,v);(void)call(h,K(8151610),K(872d078),K(705b84e),1);halt(h,4,K(8151614),K(8151614),0);}
 put(h,K(814ffb4),sp+0x40,8,args);U start=get(h,K(814ffbc),K(79d8948),8);h->r->avail_start=start;put(h,K(814ffc4),K(79d90e8),8,start);
 U root=get(h,K(814ffcc),K(79d8f70),8);h->r->root_pa=root;put(h,K(814ffd4),K(79d90f8),8,root);put(h,K(814ffd8),sp+0x58,8,0);
 unsigned rc=translate(h,root,sp+0x58);h->r->value=rc;U va=get(h,K(814ffe4),sp+0x58,8);if(rc)va=0;h->r->root_va=va;put(h,K(814fff4),K(79d9100),8,va);
 phys=get(h,K(814fff8),K(7a93b30),8);size=get(h,K(814fffc),K(ab9bfb0),8);end=phys+size;h->r->avail_end=end;
 put(h,K(8150008),K(79d9108),8,end);put(h,K(8150010),K(7a64c70),8,phys);put(h,K(815001c),K(7a64c78),8,end&~UINT64_C(0x3fff));put(h,K(8150024),K(79d9110),8,end);
 h->r->stop=K(8150028);h->r->reached_layout=1;
}
int vm_arm_vm_handoff_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,arm_vm_handoff_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};if(x)memcpy(h.x,x,sizeof(h.x));
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,entry,profile,0);if(entry==K(814f6d8))handoff(&h);else if(entry==K(814fedc))memory_prefix(&h);else if(entry==K(8726c8c)){r->value=translate(&h,h.x[0],h.x[1]);r->returned=1;r->stop=ret;}else halt(&h,4,entry,entry,0);}
 return(int)r->status;
}


