/* Actual 21G101 T8132 SPTM88618 region merge. The final qsort is the
 * explicitly declared Apple Libc algorithm semantic component, with PC0
 * array transfers; its generic CPU and private stack are not modeled here. */
#include "sptm_boot_regions.h"
#include "sptm_io_sort.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
#define BIT(n) (UINT64_C(1)<<(n))
typedef struct {const mapper_bus*b;sptm_boot_regions_result*r;U base;
 sptm_boot_regions_state state;jmp_buf fault;unsigned char *volatile scratch;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void semantic_sort(H*h,uint32_t count){
 h->r->semantic_sort=1;
 size_t bytes=(size_t)count*24;
 if(count&&bytes/24!=count)stop(h,4,0,0,0);
 h->scratch=malloc(bytes);if(!h->scratch)stop(h,4,0,0,bytes);
 for(size_t off=0;off<bytes;off+=8){U v=rd(h,0,S(a5a60)+off,8);for(unsigned j=0;j<8;j++)h->scratch[off+j]=(unsigned char)(v>>(8*j));}
 uint64_t comparisons=0;
 if(vm_sptm_region_sort_rows(h->scratch,bytes,count,&comparisons))stop(h,4,0,0,bytes);
 h->r->comparisons=comparisons;
 for(size_t off=0;off<bytes;off+=8){U v=0;for(unsigned j=0;j<8;j++)v|=(U)h->scratch[off+j]<<(8*j);wr(h,0,S(a5a60)+off,8,v);}
 free(h->scratch);h->scratch=NULL;
}
static void legacy_run(H*h,const U x[31],U caller_sp,U ret){
 U sp=caller_sp-0x30;pair(h,S(88620),sp+0x20,x[29],x[30]);
 uint32_t input_count=(uint32_t)rd(h,S(8862c),S(a5410),4);
 if(!input_count){
  wr(h,S(88740),sp,8,S(d0b7));
  h->r->pending=(service_table_call){.pc=S(8874c),.target=S(94a84),.return_pc=S(88750),.arguments={S(d08e)},.defined_argument_mask=1};
  stop(h,4,S(94a84),S(94a84),0);
 }
 U va=rd(h,S(8863c),S(a5430),8);wr(h,S(88640),sp+0x18,8,va);
 U pa=rd(h,S(88644),S(a5428),8);wr(h,S(88648),sp+0x10,8,pa);
 U first=rd(h,S(8864c),sp+0x10,8),second=rd(h,S(8864c),sp+0x18,8);
 pair(h,S(88658),S(a5a60),first,second);
 U pages=rd(h,S(8865c),S(a5438),4);wr(h,S(88660),S(a5a70),4,pages);
 uint32_t last=0;
 for(U i=1;i<input_count;i++){
  U descriptor=S(a5428)+i*40;
  uint32_t n=(uint32_t)rd(h,S(886d8),descriptor+16,4);if(!n)continue;
  U row=S(a5a60)+(U)last*24;
  uint32_t old=(uint32_t)rd(h,S(886e4),row+16,4);
  U old_va=rd(h,S(886e8),row+8,8),span=(U)old<<14;
  U new_va=rd(h,S(886f0),descriptor+8,8),new_pa;
  if(new_va==old_va+span){
   U old_pa=rd(h,S(88708),row,8);new_pa=rd(h,S(8870c),descriptor,8);
   if(new_pa==old_pa+span){wr(h,S(886c8),row+16,4,(uint32_t)(old+n));continue;}
  }else new_pa=rd(h,S(88720),descriptor,8);
  last++;row=S(a5a60)+(U)last*24;
  pair(h,S(8872c),row,new_pa,new_va);wr(h,S(88730),row+16,4,n);
 }
 uint32_t count=last+1;wr(h,S(88678),S(a5a58),4,count);h->r->rows=count;
 (void)rd(h,S(8869c),sp+0x20,8);(void)rd(h,S(8869c),sp+0x28,8);
 semantic_sort(h,count);h->r->stop=ret;h->r->returned=1;
 /* Both original APIs are void. Generic qsort's incidental X0 is outside
  * the semantic boundary, so value remains the initialized zero. */
}
static void set(H*h,unsigned n,U v){h->state.x[n]=v;h->state.known_mask|=BIT(n);}
static void cmp(H*h,U a,U b,unsigned width){
 U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U v=(a-b)&mask;unsigned sign=width-1;
 h->state.nzcv=((v>>sign)<<3)|((v==0)<<2)|((a>=b)<<1)|((((a^b)&(a^v))>>sign)&1);h->state.nzcv_known=1;
}
static U auth(H*h,unsigned kind,U pc,U word,U value,U modifier){
 U out=modifier;h->r->actions++;
 if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))stop(h,3,pc,word,0);
 return out;
}
static void dependency(H*h,U pc,U target,unsigned mask){
 h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=h->state.x[30],.defined_argument_mask=mask};
 for(unsigned i=0;i<8;i++)h->r->pending.arguments[i]=h->state.x[i];
 stop(h,4,target,target,0);
}
/* Structured adjacent-range coalescing. Registers record the original loop's
 * live temporaries, including pre-indexed X15 and zero-extended W operations. */
static void active_run(H*h,U caller_sp){
 U*x=h->state.x;
 set(h,30,auth(h,17,S(88618),UINT64_C(0xd503237f),x[30],caller_sp));
 h->state.sp=caller_sp-0x30;U sp=h->state.sp;
 pair(h,S(88620),sp+0x20,x[29],x[30]);set(h,29,sp+0x20);
 set(h,10,rd(h,S(8862c),S(a5410),4));
 if(!x[10]){
  set(h,8,S(d0b7));wr(h,S(88740),sp,8,x[8]);set(h,0,S(d08e));set(h,30,S(88750));dependency(h,S(8874c),S(94a84),1);
 }
 set(h,9,S(a5428));set(h,8,rd(h,S(8863c),x[9]+8,8));wr(h,S(88640),sp+0x18,8,x[8]);
 set(h,8,rd(h,S(88644),x[9],8));wr(h,S(88648),sp+0x10,8,x[8]);
 U qlo=rd(h,S(8864c),sp+0x10,8),qhi=rd(h,S(8864c),sp+0x18,8);set(h,8,S(a5a60));pair(h,S(88658),x[8],qlo,qhi);
 set(h,9,rd(h,S(8865c),x[9]+16,4));wr(h,S(88660),x[8]+16,4,x[9]);cmp(h,x[10],1,32);
 if(x[10]==1)set(h,9,0);
 else{
  set(h,9,0);set(h,10,x[10]-1);set(h,11,24);set(h,12,S(a5450));
  for(;;){
   set(h,13,rd(h,S(886d8),x[12]+16,4));
   if(x[13]){
    set(h,15,x[8]+(U)(uint32_t)x[9]*(uint32_t)x[11]);set(h,15,x[15]+16);set(h,16,rd(h,S(886e4),x[15],4));
    set(h,17,rd(h,S(886e8),x[15]-8,8));set(h,0,x[16]<<14);set(h,14,rd(h,S(886f0),x[12]+8,8));set(h,17,x[0]+x[17]);cmp(h,x[14],x[17],64);
    int merge=0;
    if(x[14]==x[17]){
     set(h,17,(uint32_t)x[9]);set(h,17,x[17]*x[11]);set(h,1,rd(h,S(88708),x[8]+x[17],8));set(h,17,rd(h,S(8870c),x[12],8));set(h,0,x[1]+x[0]);cmp(h,x[17],x[0],64);merge=x[17]==x[0];
    }else set(h,17,rd(h,S(88720),x[12],8));
    if(merge){set(h,13,(uint32_t)(x[16]+x[13]));wr(h,S(886c8),x[15],4,x[13]);}
    else{set(h,9,(uint32_t)(x[9]+1));set(h,15,x[8]+(U)(uint32_t)x[9]*(uint32_t)x[11]);pair(h,S(8872c),x[15],x[17],x[14]);wr(h,S(88730),x[15]+16,4,x[13]);}
   }
   set(h,12,x[12]+40);U old=x[10];set(h,10,old-1);cmp(h,old,1,64);if(!x[10])break;
  }
 }
 set(h,1,(uint32_t)(x[9]+1));set(h,8,S(a5000));wr(h,S(88678),x[8]+0xa58,4,x[1]);h->r->rows=x[1];
 set(h,0,S(a5a60));set(h,16,S(88750));set(h,17,0xe4fe);
 set(h,16,auth(h,SPTM_REGIONS_PACIA_X16_X17,S(88690),UINT64_C(0xdac10230),x[16],x[17]));
 set(h,3,x[16]);set(h,2,24);set(h,29,rd(h,S(8869c),sp+0x20,8));set(h,30,rd(h,S(8869c),sp+0x28,8));h->state.sp=caller_sp;
 set(h,30,auth(h,SPTM_REGIONS_AUTIBSP,S(886a4),UINT64_C(0xd50323ff),x[30],caller_sp));
 dependency(h,S(886a8),S(6d014),15);
}
int vm_sptm_boot_regions_state_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U known,U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_regions_result*r,sptm_boot_regions_state*out){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));
 H storage={.b=b,.r=r,.base=base,.scratch=NULL};H*h=&storage;
 if(x)memcpy(h->state.x,x,sizeof(h->state.x));
 h->state.known_mask=x?known:0;h->state.sp=sp;h->state.sp_known=1;
 if(!setjmp(h->fault)){
  if(entry!=S(88618))stop(h,4,entry,entry,0);
  if(profile!=7&&profile!=8)stop(h,3,entry,UINT64_C(0xd503237f),0);
  if(!x||(known&(BIT(29)|BIT(30)))!=(BIT(29)|BIT(30)))stop(h,4,entry,entry,0);
  if(profile==7){legacy_run(h,x,sp,ret);h->state.known_mask&=UINT64_C(0x3ff80000);}
  else active_run(h,sp);
 }
 free(h->scratch);
 if(out){if(profile==7)memset(out,0,sizeof(*out));else *out=h->state;}
 return(int)r->status;
}
int vm_sptm_boot_regions_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_regions_result*r){
 return vm_sptm_boot_regions_state_at_reference(b,base,entry,x,UINT64_C(0x7fffffff),sp,ret,profile,invoke,opaque,r,NULL);
}
int vm_sptm_boot_regions_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_regions_result*r){
 return vm_sptm_boot_regions_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
