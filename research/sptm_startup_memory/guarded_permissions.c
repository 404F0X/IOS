#include "guarded_permissions.h"
int sptm_guarded_permissions(uint64_t b,struct gp_frame*f,struct gp_state*s,const struct gp_services*svc,int present){
 if(!present)return 1;
 static const uint8_t el[16]={0,5,4,6,0,5,4,0,0,1,4,6,0,5,4,6};
 static const uint8_t gl[16]={0,0,0,0,5,5,5,5,4,4,4,4,6,6,6,6};
 s->pperm=f->x[0];
 for(unsigned i=0;i<16;i++){
  unsigned k=(s->pperm>>(4*i))&15,u=(s->uperm>>(4*i))&15;
  s->view[i][0]=el[k];s->view[i][1]=el[u];s->view[i][2]=gl[k];s->view[i][3]=gl[u];
 }
 f->x[0]=s->config=0xff;
 /* Explicit ABI supplies complete empty inventories and synchronous service. */
 s->isb++;s->tlbi++;s->dsb++;s->ic++;
 s->sp1=f->sp;s->pstate&=~UINT64_C(1);f->sp=s->sp0;
 s->sp0=f->sp=f->x[1];
 s->pstate&=~(UINT64_C(1)<<22);
 f->pc=f->x[30];if(f->pc!=b+0x74fa4)return 2;
 f->x[0]=f->x[19];f->x[30]=b+0x74fac;f->pc=b+0x75300;
 uint64_t signed_lr;
 if(svc->pac(svc->context,f->x[30],f->sp,&signed_lr))return -1;
 f->x[30]=signed_lr;s->sp0=f->sp-=0x50;f->pc=b+0x75308;
 if(svc->write(svc->context,f->pc,f->sp+0x30,f->x[20]))return -1;
 if(svc->write(svc->context,f->pc,f->sp+0x38,f->x[19]))return -1;
 f->pc=b+0x7530c;
 if(svc->write(svc->context,f->pc,f->sp+0x40,f->x[29]))return -1;
 if(svc->write(svc->context,f->pc,f->sp+0x48,f->x[30]))return -1;
 f->x[29]=f->sp+0x40;f->x[8]=3;f->pc=b+0x75318;
 return 3;
}
