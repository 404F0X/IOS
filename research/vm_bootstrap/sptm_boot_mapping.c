/* Actual pre-MMU outer mapping. Table and region producers share this Bus. */
#include "sptm_boot_mapping.h"
#include "sptm_boot_tables.h"
#include "sptm_boot_regions.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_mapping_result*r;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,U v){if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,8,v))stop(h,2,pc,a,8);h->r->writes++;}
static void tables(H*h,U x[31],U sp,U entry,U ret){
 sptm_boot_tables_result child;x[30]=ret;
 if(entry==S(87de4))h->r->reserve_calls++;else h->r->commit_calls++;
 vm_sptm_boot_tables_reference(h->b,entry,x,sp,ret,7,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
 if(child.status||!child.returned){h->r->pending=child.pending;stop(h,child.status?child.status:4,child.stop,child.missing,child.width);}
 x[0]=child.value;
}
static void reserve(H*h,U x[31],U sp,U va,U pool,U protected_table,U ret){
 x[0]=va;x[1]=pool;x[2]=0;x[3]=9;x[4]=3;x[5]=protected_table;tables(h,x,sp,S(87de4),ret);
}
static void regions(H*h,U x[31],U sp){
 sptm_boot_regions_result child;x[30]=S(89098);
 vm_sptm_boot_regions_reference(h->b,S(88618),x,sp,S(89098),7,h->invoke,h->opaque,&child);
 h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
 h->r->region_count=child.rows;h->r->comparisons=child.comparisons;h->r->semantic_sort=child.semantic_sort;
 if(child.status||!child.returned){h->r->pending=child.pending;stop(h,child.status?child.status:4,child.stop,child.missing,child.width);}
 x[0]=child.value;
}
static void mapping(H*h,const U initial[31],U sp){
 U x[31];memcpy(x,initial,sizeof(x));U count=rd(h,S(88f18),S(a5410),4);
 if(count){
  x[23]=0;x[25]=40;x[28]=1;
  do{
   U row=x[26]+x[23]*40;x[20]=row+32;U pages=rd(h,S(88f48),x[20],4);
   if(pages){
    x[24]=0;x[27]=0;x[19]=row+24;x[21]=row+36;
    do{
     U va=rd(h,S(88f64),x[19],8)+x[24],flags=rd(h,S(88f6c),x[21],1),pool=flags&0x20?0:flags&0x40?1:2;
     reserve(h,x,sp,va,pool,0,S(88f94));x[27]++;pages=rd(h,S(88f98),x[20],4);x[24]+=0x4000;
    }while(x[27]<pages);
    x[27]=S(a5000);
    if(pages){
     x[21]=0;x[24]=0;
     do{
      U va=rd(h,S(88fb8),x[19],8)+x[21];reserve(h,x,sp,va,2,0,S(88fd8));
      x[24]++;pages=rd(h,S(88fdc),x[20],4);x[21]+=0x4000;
     }while(x[24]<pages);
    }
   }
   x[23]++;count=rd(h,S(88f38),S(a5410),4);
  }while(x[23]<count);
 }
 x[19]=0;x[20]=0x800;
 do{
  U va=rd(h,S(88ff8),x[27]+0xe20,8)+x[19];reserve(h,x,sp,va,2,1,S(89018));
  x[19]+=0x4000;x[20]--;
 }while(x[20]);
 count=rd(h,S(89028),S(a5410),4);x[21]=S(a53f8);x[24]=S(59000);x[23]=S(5b000);x[27]=S(a5000);x[25]=rd(h,S(89040),sp+0x28,8);
 if(count){
  x[19]=0;x[20]=S(a543c);
  do{
   if(!(rd(h,S(89068),x[20],1)&4)){
    x[0]=rd(h,S(89070),x[20]-12,8);x[1]=rd(h,S(89074),x[20]-20,8);x[2]=rd(h,S(89078),x[20]-4,4);x[3]=16;x[4]=0;
    tables(h,x,sp,S(8810c),S(89088));count=rd(h,S(8908c),S(a5410),4);
   }
   x[19]++;x[20]+=40;
  }while(x[19]<count);
 }
 regions(h,x,sp);U old=rd(h,S(8909c),x[21],8);wr(h,S(8909c),x[21],old|0x100);h->r->phase_flags=old|0x100;
 if(old&0x100)stop(h,4,S(89bec),S(89bec),0);
 h->r->value=x[0];h->r->stop=S(890a4);
}
int vm_sptm_boot_mapping_reference(const mapper_bus*b,U entry,const U x[31],U sp,U boundary,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_mapping_result*r){
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque};if(setjmp(h.fault))return(int)r->status;
 if(profile!=7)stop(&h,3,entry,entry,0);
 if(entry!=S(88f14)||boundary!=S(890a4))stop(&h,4,entry,entry,0);
 mapping(&h,x,sp);return(int)r->status;
}
