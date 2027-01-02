/* Actual893A4..893C4 context publication on the current software CPU. */
#include "sptm_main_source_context.h"
#include <string.h>
typedef mapper_word U;
static int act(const mapper_bus*b,sptm_main_source_context_result*r,
 unsigned kind,U pc,U operand,U word){
 U value=0;r->actions++;
 if(!b||!b->action||!b->action(b->opaque,kind,pc,operand,&value)){
  r->status=3;r->stop=pc;r->missing=word;return 0;
 }
 return 1;
}
int vm_sptm_main_source_context_at_reference(const mapper_bus*b,U base,U entry,
 const sptm_boot_allocate_state*input,sptm_main_source_context_result*r,
 sptm_boot_allocate_state*out){
 if(!r||!out)return 4;
 memset(r,0,sizeof(*r));memset(out,0,sizeof(*out));
 if(!input||entry!=base+0x893a4||!(input->known_mask&(UINT64_C(1)<<8))){r->status=4;r->stop=entry;r->missing=entry;return 4;}
 *out=*input;r->root0=out->x[8];
 if(!act(b,r,13,base+0x893a4,out->x[8],UINT64_C(0xd5182008)))return r->status;
 if(!act(b,r,11,base+0x893a8,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf)))return r->status;
 U value=0;
 if(!b||!b->read||!b->read(b->opaque,base+0x893b0,base+0x5bb30,8,&value)){
  r->status=1;r->stop=base+0x893b0;r->missing=base+0x5bb30;r->width=8;return r->status;
 }
 r->reads++;out->x[8]=value&~UINT64_C(1);out->known_mask|=UINT64_C(1)<<8;r->root1=out->x[8];
 if(!act(b,r,13,base+0x893b8,out->x[8],UINT64_C(0xd5182028)))return r->status;
 if(!act(b,r,11,base+0x893bc,UINT64_C(0xd5033fdf),UINT64_C(0xd5033fdf)))return r->status;
 if(!act(b,r,20,base+0x893c0,0,UINT64_C(0xd508871f)))return r->status;
 if(!act(b,r,11,base+0x893c4,UINT64_C(0xd503363f),UINT64_C(0xd503363f)))return r->status;
 /* Later words are an explicit unexecuted path, not a completed continuation. */
 r->status=4;r->stop=base+0x893c8;r->missing=r->stop;return r->status;
}
