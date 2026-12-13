#include "sptm_main_source_ordering.h"
#include <string.h>
typedef mapper_word U;
static int action(const mapper_bus*b,sptm_main_source_ordering_result*r,
 unsigned kind,U pc,U operand,U word,U*out){
 r->actions++;
 if(!b||!b->action||!b->action(b->opaque,kind,pc,operand,out)){
  r->status=3;r->stop=pc;r->missing=word;return 0;
 }
 return 1;
}
int vm_sptm_main_source_ordering_at_reference(const mapper_bus*b,U base,U entry,
 const sptm_boot_allocate_state*input,sptm_main_source_ordering_result*r,
 sptm_boot_allocate_state*out){
 if(!r||!out)return 4;
 memset(r,0,sizeof(*r));memset(out,0,sizeof(*out));
 if(!input||entry!=base+0x89384){r->status=4;r->stop=entry;r->missing=entry;return 4;}
 *out=*input;U value=0;
 if(!action(b,r,11,base+0x89384,UINT64_C(0xd5033a9f),UINT64_C(0xd5033a9f),&value))return r->status;
 r->barriers_completed++;
 if(!action(b,r,11,base+0x89388,UINT64_C(0xd5033b9f),UINT64_C(0xd5033b9f),&value))return r->status;
 r->barriers_completed++;
 if(!action(b,r,12,base+0x8938c,UINT64_C(0xd5382009),UINT64_C(0xd5382009),&value))return r->status;
 out->x[9]=value;out->known_mask|=UINT64_C(1)<<9;r->current_ttbr0=value;
 if(!b||!b->read||!b->read(b->opaque,base+0x89394,base+0x5bb38,8,&value)){
  r->status=1;r->stop=base+0x89394;r->missing=base+0x5bb38;r->width=8;return r->status;
 }
 r->reads++;out->x[8]=value&UINT64_C(0xffffffffffff);out->known_mask|=UINT64_C(1)<<8;r->produced_ttbr0=out->x[8];
 U a=out->x[9],z=out->x[8],difference=a-z;
 out->nzcv=((difference>>63)<<3)|((difference==0)<<2)|((a>=z)<<1)|((((a^z)&(a^difference))>>63)&1);out->nzcv_known=1;
 if(a!=z){
  /*893A0 B.EQ was not taken; retain the actual proposed X8 at the MSR.*/
  (void)action(b,r,13,base+0x893a4,z,UINT64_C(0xd5182008),&value);
 }else{
  (void)action(b,r,11,base+0x893a8,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf),&value);
 }
 return r->status;
}
