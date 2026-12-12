/* Actual 21G101 T8132 SPTM88618 region merge. The final qsort is the
 * explicitly declared Apple Libc algorithm semantic component, with PC0
 * array transfers; its generic CPU and private stack are not modeled here. */
#include "sptm_boot_regions.h"
#include "sptm_io_sort.h"
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_boot_regions_result*r;jmp_buf fault;unsigned char *volatile scratch;} H;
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
static void run(H*h,const U x[31],U caller_sp,U ret){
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
int vm_sptm_boot_regions_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_regions_result*r){
 (void)invoke;(void)opaque;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.scratch=NULL};
 if(setjmp(h.fault)){free(h.scratch);return(int)r->status;}
 if(entry!=S(88618))stop(&h,4,entry,entry,0);
 if(profile!=7)stop(&h,3,entry,UINT64_C(0xd503237f),0);
 run(&h,x,sp,ret);return 0;
}
