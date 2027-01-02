/* Independent public-XNU-shaped Args/root/pmap prefix. Every allocation,
 * source pointer, bitmap and physical-region row is read from the supplied
 * Bus. This case's compact-ID inventory is immutable image static storage. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef struct{void*context;int(*read)(void*,U,void*,U);int(*write)(void*,U,const void*,U);}API;
#define TRY(x) do{int rc=(x);if(rc)return rc;}while(0)
static int rd(API*a,U p,unsigned n,U*v){*v=0;return a->read(a->context,p,v,n);}
static int wr(API*a,U p,unsigned n,U v){return a->write(a->context,p,&v,n);}

static int physical_to_virtual(API*a,U k,U pa,U*va){
 U ready,count,rows;TRY(rd(a,k+0x7ad6468,1,&ready));if(!ready)return -1;
 TRY(rd(a,k+0x7ad6470,8,&count));TRY(rd(a,count,4,&count));TRY(rd(a,k+0x7ad6478,8,&rows));
 for(U i=0;i<count;i++){
  U base,virt,pages;TRY(rd(a,rows+i*24,8,&base));TRY(rd(a,rows+i*24+8,8,&virt));
  TRY(rd(a,rows+i*24+16,4,&pages));
  if(pa>=base&&pa<base+(pages<<14)){*va=virt+pa-base;return *va?0:-4;}
 }
 return -4;
}
typedef struct{U root_pa,root_va,group,id,attr,fault;}Result;
int bootstrap_reference(API*a,U k,U source,Result*r){
 uint8_t args[0x188];TRY(a->read(a->context,source,args,sizeof args));
 U copy=k+0x79d8e68;TRY(a->write(a->context,copy,args,sizeof args));
 TRY(wr(a,k+0x7ad54b0,8,copy));
 TRY(rd(a,copy+0x108,8,&r->root_pa));TRY(wr(a,k+0x79d90f8,8,r->root_pa));
 TRY(physical_to_virtual(a,k,r->root_pa,&r->root_va));TRY(wr(a,k+0x79d9100,8,r->root_va));

 U group=k+0xab81948,table=k+0xab2c338,n,flags,phase;uint8_t zero[0x58]={0};
 r->group=group;TRY(rd(a,k+0x79d1c48,4,&flags));
 TRY(a->write(a->context,group,zero,sizeof zero));TRY(wr(a,group,4,1));
 static const char name[]="pmap";TRY(a->write(a->context,group+0x18,name,sizeof name));
 TRY(rd(a,k+0x7a92e04,4,&phase));if(phase>=4)return -10;
 U first,idx;TRY(rd(a,table+0xe0,4,&first));
 idx=22-__builtin_clz((uint32_t)first|0x3ffu);
 U array,bitmap,slab=idx?512ULL<<idx:1024;
 TRY(rd(a,table+idx*8,8,&array));TRY(rd(a,table+0x60+idx*8,8,&bitmap));if(!array)return -11;
 U bit=0,word=0;
 for(;bit<slab;bit+=64){TRY(rd(a,bitmap+bit/8,8,&word));if(word)break;}
 if(!word)return -12;
 bit+=__builtin_ctzll(word);r->id=(idx?512ULL<<idx:0)+bit;if(r->id>0xffff)return -13;
 TRY(rd(a,table+0xdc,4,&n));TRY(wr(a,table+0xdc,4,(uint32_t)(n+1)));
 TRY(wr(a,table+0xe0,4,r->id+1));
 TRY(wr(a,bitmap+(bit/64)*8,8,word&~(1ULL<<(bit%64))));
 TRY(wr(a,array+r->id*8,8,group));TRY(wr(a,group+4,4,flags|r->id));

 U pmap=k+0xab81820;r->attr=k+0x79d85b0;
 TRY(wr(a,pmap+0x98,2,0));TRY(wr(a,pmap,8,r->root_va));TRY(wr(a,pmap+8,8,r->root_pa));
 /* T1SZ_BOOT=17: the pmap TTBR1 range precedes kernel_map's VA range. */
 TRY(wr(a,pmap+0x10,8,UINT64_MAX-(1ULL<<(64-17))+1));TRY(wr(a,pmap+0x18,8,UINT64_MAX));
 TRY(wr(a,pmap+0x88,4,1));TRY(wr(a,pmap+0x94,2,0x101));TRY(wr(a,pmap+0x92,1,0));
 TRY(wr(a,pmap+0x20,8,r->attr));TRY(wr(a,pmap+0x60,8,0));TRY(wr(a,pmap+0x68,8,0));
 TRY(wr(a,pmap+0x80,8,0));TRY(wr(a,pmap+0x9a,1,1));TRY(wr(a,pmap+0x90,2,0));
 TRY(rd(a,k+0x79d1cc0,4,&n));U kind=0x42^((n>>15)&2);
 uint8_t lock[8];TRY(a->read(a->context,k+0x700da10,lock,sizeof lock));
 TRY(a->write(a->context,pmap+0x30,lock,sizeof lock));
 TRY(wr(a,pmap+0x38,2,0));TRY(wr(a,pmap+0x3a,2,kind));TRY(wr(a,pmap+0x3c,4,0));
 TRY(rd(a,group+0x14,4,&n));TRY(wr(a,group+0x14,4,(uint32_t)(n+1)));
 TRY(rd(a,copy+0x68,4,&n));TRY(wr(a,k+0x79d87b4,4,n));
 /* pmap_data_bootstrap folds its descriptor geometry before mem_size. */
 TRY(wr(a,k+0x79d88c0,4,0x275));TRY(wr(a,k+0x79d88c4,4,0x3b00));
 r->fault=k+0xab9bfb0;return rd(a,r->fault,8,&n);
}
