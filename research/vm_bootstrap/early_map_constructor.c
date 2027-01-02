#include "early_map_constructor.h"
#include <string.h>
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef mapper_word U;
static int merge(early_map_constructor_result*r){
 early_map_zone_result*z=&r->zone;
 r->reads+=z->reads;r->writes+=z->writes;r->actions+=z->actions;
 if(!z->status&&z->returned)return 0;
 r->pending=z->pending;r->status=z->status?z->status:4;
 r->stop=z->stop;r->missing=z->missing;r->width=z->width;return 1;
}
static int rd(const mapper_bus*b,early_map_constructor_result*r,U pc,U a,U*v){
 if(!b||!b->read||!b->read(b->opaque,pc,a,8,v)){
  r->status=1;r->stop=pc;r->missing=a;r->width=8;return 0;
 }
 r->reads++;return 1;
}
int vm_early_map_constructor_reference(const mapper_bus*b,const U x[31],U sp,
 const early_map_zone_pauth*p,unsigned profile,service_table_invoke_fn invoke,
 void*opaque,early_map_constructor_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));r->stop=K(808a8b8);
 if(!x){r->status=4;return 4;}
 vm_early_map_zone_pauth_reference(b,K(808a8b8),x,sp,K(87350ec),p,profile,invoke,opaque,&r->zone);
 if(merge(r))return(int)r->status;
 r->published_mask|=1U<<16;
 for(unsigned id=17;id<=18;id++){
  U a[31]={0};a[0]=id==17?K(70559d7):K(70559e4);a[1]=id==17?0x20:0x48;
  a[2]=id==17?UINT64_C(0x2000000008000000):UINT64_C(0x8000000);
  a[3]=id;a[4]=id==17?K(79d6798):0;
  U ret=id==17?K(8735110):K(873512c);a[30]=ret;
  vm_early_map_zone_pauth_reference(b,K(808a2f8),a,sp+0x90,ret,p,profile,invoke,opaque,&r->zone);
  if(merge(r))return(int)r->status;
  r->published_mask|=1U<<id;
 }
 U data,size;
 if(!rd(b,r,K(8735130),K(ac68d88),&data)||!rd(b,r,K(8735138),K(ac68d90),&size))return(int)r->status;
 r->pending=(service_table_call){.pc=K(8735148),.target=K(8731890),
  .arguments={K(ab61a80),data,size},.defined_argument_mask=7,.return_pc=K(873514c)};
 r->status=4;r->stop=K(8731890);r->missing=r->stop;
 return 4;
}
