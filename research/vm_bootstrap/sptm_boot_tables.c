/* PC-aware pre-MMU table reserve/leaf commit. Algorithms are the existing
 * boot_layout.c reserve_tables/commit_leaves, with real allocator/walker calls. */
#include "sptm_boot_tables.h"
#include "sptm_boot_allocate.h"
#include "sptm_page_permissions.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_tables_result*r;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void lp(H*h,U pc,U a){(void)rd(h,pc,a,8);(void)rd(h,pc,a+8,8);}
static void unsupported(H*h,U pc){stop(h,4,pc,pc,0);}
static void barrier(H*h,U pc,U word){U out=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,11,pc,word,&out))stop(h,3,pc,word,0);h->r->actions++;}
static U metadata(H*h,U pa,U sp,U fp,U ret){
 sp-=0x20;pair(h,S(8c094),sp+0x10,fp,ret);U base=rd(h,S(8c0a4),S(5bb40),8),end=rd(h,S(8c0ac),S(5bb48),8);
 if(pa<base||pa>=end)unsupported(h,S(8c0c0));
 U meta=rd(h,S(8c140),S(594e0),8)+(U)(uint32_t)((pa-base)>>14)*16;lp(h,S(8c148),sp+0x10);return meta;
}
static U virtual_to_physical(H*h,U va,U sp,U fp,U ret){
 sp-=0x30;pair(h,S(87a7c),sp+0x10,0,0);pair(h,S(87a80),sp+0x20,fp,ret);U flags=rd(h,S(87a94),S(a53f8),8);
 if(flags&0x100)unsupported(h,S(87a9c));
 U virtual=rd(h,S(87b3c),S(59220),8),physical=rd(h,S(87b44),S(5bb40),8),pa=va-virtual+physical;lp(h,S(87b28),sp+0x20);lp(h,S(87b2c),sp+0x10);return pa;
}
static U allocate(H*h,const U x[31],U sp,U fp,U pool){
 U child[31];memcpy(child,x,sizeof(child));child[0]=9;child[1]=1;child[2]=pool;child[29]=fp;child[30]=S(87f34);sptm_boot_allocate_result r;
 vm_sptm_boot_allocate_reference(h->b,S(87334),child,sp,S(87f34),7,h->invoke,h->opaque,&r);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
static U linear(H*h,U pa,U base_pc,U virtual_pc){U base=rd(h,base_pc,S(5bb40),8),virtual=rd(h,virtual_pc,S(59220),8);return pa-base+virtual;}
static void reserve(H*h,const U x[31],U caller_sp,U ret){
 U sp=caller_sp-0xa0;for(unsigned i=0;i<6;i++){unsigned r=i==5?29:28-2*i;pair(h,S(87dec)+4*i,sp+0x40+16*i,x[r],x[r==29?30:r-1]);}
 wr(h,S(87e10),sp+0x38,4,x[1]);wr(h,S(87e10),sp+0x3c,4,x[2]);
 if(!(uint32_t)x[1]&&(uint32_t)x[3]!=9)unsupported(h,S(880cc));
 if((uint32_t)x[3]!=9&&(uint32_t)x[3]!=0x13)unsupported(h,S(880f8));
 U root=rd(h,S(87e38),S(5bb30),8),flags=rd(h,S(87e44),S(a53f8),8);h->r->root=root;wr(h,S(87e4c),sp+0x28,8,x[3]);
 if(flags&0x100)unsupported(h,S(87e54));
 U table=linear(h,root,S(880e0),S(880e8)),protection=(uint32_t)x[5]?UINT64_C(0x0800000000000003):3;wr(h,S(87eb4),sp+0x30,8,protection);
 for(U level=1;level<(uint32_t)x[4];level++){
  U geometry=S(fc80)+level*0x38,shift=rd(h,S(87ee4),geometry+0x10,8),mask=rd(h,S(87ee4),geometry+0x18,8),slot=table+(U)(uint32_t)((x[0]&mask)>>(shift&63))*8,pte=rd(h,S(87ef4),slot,8);
  if((pte&3)!=3){flags=rd(h,S(87f04),S(a53f8),8);if(flags&0x800)unsupported(h,S(88080));
   U lower=rd(h,S(87f18),sp+0x38,4),upper=rd(h,S(87f18),sp+0x3c,4),pool=level==2?lower:level==1?upper:0,pa=allocate(h,x,sp,sp+0x90,pool);
   U base=rd(h,S(87f38),S(5bb40),8),offset=pa-base,index=(uint32_t)(offset>>14),meta=rd(h,S(87f48),S(594e0),8)+(U)(uint32_t)(offset>>14)*16;wr(h,S(87f58),meta+4,1,level+1);
   base=rd(h,S(87f5c),S(5bb40),8);protection=rd(h,S(87f68),sp+0x30,8);pte=(base+(index<<14))|protection;wr(h,S(87f70),slot,8,pte);h->r->pte=pte;
   U slot_pa=virtual_to_physical(h,slot,sp,sp+0x90,S(87f7c)),parent=metadata(h,slot_pa,sp,sp+0x90,S(87f80)),dense=rd(h,S(87f84),S(594e0),8),old=rd(h,S(87f90),parent+8,2);wr(h,S(87f90),parent+8,2,old+1);if(old>=0x800)unsupported(h,S(8809c));
   U child=dense+index*16;old=rd(h,S(87fa4),child+6,2);wr(h,S(87fa4),child+6,2,old+1);if(old>=0xfff5)unsupported(h,S(880ac));flags=rd(h,S(87fb4),S(a53f8),8);if(flags&0x100)unsupported(h,S(87fbc));
  }
  flags=rd(h,S(87ff4),S(a53f8),8);if(flags&0x100)unsupported(h,S(87ffc));table=linear(h,pte&UINT64_C(0xfffffffff000),S(88048),S(88050));
 }
 for(unsigned i=0;i<6;i++)lp(h,S(88060)+4*i,sp+0x90-i*16);
 h->r->value=table;h->r->returned=1;h->r->stop=ret;
}
static U leaf(H*h,const U x[31],U sp,U fp,U va){
 U child[31];memcpy(child,x,sizeof(child));child[0]=va;child[29]=fp;child[30]=S(88178);sptm_page_permissions_result r;
 vm_sptm_page_permissions_reference(h->b,S(87100),child,sp,S(88178),7,h->invoke,h->opaque,&r);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
static void commit(H*h,const U x[31],U caller_sp,U ret){
 U sp=caller_sp-0x80;for(unsigned i=0;i<6;i++){unsigned r=i==5?29:28-2*i;pair(h,S(88114)+4*i,sp+0x20+16*i,x[r],x[r==29?30:r-1]);}
 if(rd(h,S(88138),S(a53f8),8)&0x20000)unsupported(h,S(88280));
 U va=x[0],pa=x[1],last=0;
 for(U left=(uint32_t)x[2];left;left--,va+=0x4000,pa+=0x4000){U slot=leaf(h,x,sp,sp+0x70,va);h->r->leaf_slot=slot;if(!slot)unsupported(h,S(88230));if((rd(h,S(8817c),slot,8)&3)==3)unsupported(h,S(88248));
  U attribute=x[3];if((uint32_t)attribute==16){U base=rd(h,S(8819c),S(5bb40),8),meta=rd(h,S(881a8),S(594e0),8)+(U)(uint32_t)((pa-base)>>14)*16,kind=rd(h,S(881b0),meta+2,1);attribute=rd(h,S(881b8),S(5bb57)+kind*0x38,1);}
  U pte=(pa&UINT64_C(0xfffffffff000))|(((uint32_t)attribute<<4)&0xc0)|((attribute&3)<<53)|((U)(uint32_t)x[4]<<2)|0x603;wr(h,S(881dc),slot,8,pte);h->r->pte=pte;
  U slot_pa=virtual_to_physical(h,slot,sp,sp+0x70,S(881e4));last=metadata(h,slot_pa,sp,sp+0x70,S(881e8));U old=rd(h,S(881ec),last+8,2);wr(h,S(881ec),last+8,2,old+1);if(old>=0x800)unsupported(h,S(88260));
 }
 barrier(h,S(88208),UINT64_C(0xd5033bbf));barrier(h,S(8820c),UINT64_C(0xd5033fdf));for(unsigned i=0;i<6;i++)lp(h,S(88210)+4*i,sp+0x70-i*16);h->r->value=last;h->r->returned=1;h->r->stop=ret;
}
int vm_sptm_boot_tables_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_tables_result*r){
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque};if(setjmp(h.fault))return(int)r->status;if(profile!=7)stop(&h,3,entry,UINT64_C(0xd503237f),8);if(entry==S(87de4))reserve(&h,x,sp,ret);else if(entry==S(8810c))commit(&h,x,sp,ret);else unsupported(&h,entry);return(int)r->status;
}
