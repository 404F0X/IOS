/* Existing helpers own their genuine nested frames. This translation unit
 * adds only the unmodelled resume point after the allocator, without editing
 * the existing structured table implementation. */
#include "sptm_boot_tables.c"
#include "sptm_boot_retype.h"
typedef struct {U stop,missing,width,reads,writes,actions,stage,returned;unsigned status;} ResumeResult;
static void execute_reserve_tail(H*h){
 if(setjmp(h->fault))return;
  U*x=h->x;
  x[11]=S(5b000);x[8]=rd(h,S(87f38),S(5bb40),8);x[8]=x[0]-x[8];x[9]=x[8]>>14;x[10]=rd(h,S(87f48),S(594e0),8);x[24]=(x[8]>>14)&UINT64_C(0xffffffff);x[8]=x[10]+(U)(uint32_t)x[9]*16;x[9]=(uint32_t)(x[27]+1);wr(h,S(87f58),x[8]+4,1,x[9]);
  x[8]=rd(h,S(87f5c),S(5bb40),8);x[20]=x[24]<<14;x[8]+=x[20];x[9]=rd(h,S(87f68),h->sp+0x30,8);x[19]=x[9]|x[8];wr(h,S(87f70),x[23],8,x[19]);
  (void)virtual_to_physical(h,x[23],S(87f7c));(void)metadata(h,x[0],S(87f80));
  x[10]=rd(h,S(87f84),S(594e0),8);x[8]=x[0]+8;x[11]=1;x[9]=rd(h,S(87f90),x[8],2);wr(h,S(87f90),x[8],2,(uint16_t)(x[9]+1));cmp(h,(uint32_t)x[9],0x800,32);if(x[9]>=0x800)unsupported(h,S(8809c));
  x[8]=x[10]+x[24]*16+6;x[9]=rd(h,S(87fa4),x[8],2);wr(h,S(87fa4),x[8],2,(uint16_t)(x[9]+1));x[10]=0xfff5;cmp(h,(uint32_t)x[9],x[10],32);if(x[9]>=x[10])unsupported(h,S(880ac));
  x[8]=rd(h,S(87fb4),x[25],8);if(!(x[8]&0x100))unsupported(h,S(87fe4));
  x[8]=rd(h,S(87fc0),S(5bb40),8);x[0]=x[8]+x[20];cmp(h,x[27],2,64);x[8]=rd(h,S(87fcc),h->sp+0x28,8);x[9]=9;x[3]=x[27]==2?(uint32_t)x[8]:9;x[1]=1;x[2]=0xff;x[30]=S(87fe4);
  sptm_boot_retype_state in,end;memcpy(in.x,x,sizeof(in.x));in.known_mask=UINT64_C(0x7ff8000f);in.sp=h->sp;in.nzcv=h->nzcv;in.sp_known=1;in.nzcv_known=h->nzcv_known;sptm_boot_retype_result rr;
  vm_sptm_boot_retype_state_at_reference(h->b,h->base,S(87b68),&in,S(87fe4),8,0,0,&rr,&end);
  h->r->reads+=rr.reads;h->r->writes+=rr.writes;h->r->actions+=rr.actions;memcpy(x,end.x,sizeof(end.x));h->known=end.known_mask;h->sp=end.sp;h->nzcv=end.nzcv;h->nzcv_known=end.nzcv_known;
  stop(h,rr.status?rr.status:4,rr.stop,rr.missing,rr.width);
}
int vm_sptm_entry_slot_cpu_reserve_tail(const mapper_bus*b,U base,const sptm_boot_tables_state*input,ResumeResult*r,sptm_boot_tables_state*out){
 sptm_boot_tables_result result={0};H storage={.b=b,.r=&result,.base=base,.profile=8,.sp=input->sp,.known=input->known_mask,.nzcv=input->nzcv,.nzcv_known=input->nzcv_known};H*h=&storage;memcpy(h->x,input->x,sizeof(h->x));
 execute_reserve_tail(h);
 memset(r,0,sizeof(*r));r->stop=result.stop;r->missing=result.missing;r->width=result.width;r->reads=result.reads;r->writes=result.writes;r->actions=result.actions;r->stage=3;r->status=result.status;
 memcpy(out->x,h->x,sizeof(out->x));out->known_mask=h->known;out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=h->nzcv_known;return (int)r->status;
}
static void execute_reserve_finish(H*h){
 if(setjmp(h->fault))return;
  U*x=h->x;x[20]=x[21];x[21]=0x38;x[24]=x[26];x[0]=x[19]&UINT64_C(0xfffffffff000);U flags=rd(h,S(87ff4),x[25],8);x[0]=reserve_address(h,x[0],flags,0);x[27]++;cmp(h,x[27],x[28],64);if(x[27]!=x[28])unsupported(h,S(87ed4));epilogue(h,S(88060),0xa0,S(8832c));
}
int vm_sptm_entry_slot_cpu_reserve_finish(const mapper_bus*b,U base,const sptm_boot_tables_state*input,ResumeResult*r,sptm_boot_tables_state*out){
 sptm_boot_tables_result result={0};H storage={.b=b,.r=&result,.base=base,.profile=8,.sp=input->sp,.known=input->known_mask,.nzcv=input->nzcv,.nzcv_known=input->nzcv_known};H*h=&storage;memcpy(h->x,input->x,sizeof(h->x));
 execute_reserve_finish(h);
 memset(r,0,sizeof(*r));r->stop=result.stop;r->missing=result.missing;r->width=result.width;r->reads=result.reads;r->writes=result.writes;r->actions=result.actions;r->stage=6;r->status=result.status;r->returned=result.returned;
 memcpy(out->x,h->x,sizeof(out->x));out->known_mask=h->known;out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=h->nzcv_known;return (int)r->status;
}
