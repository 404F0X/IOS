#include "counter_setup.h"
static uint64_t flags_sub(uint64_t a,uint64_t b){uint64_t r=a-b;return((r>>63)<<3)|((r==0)<<2)|((a>=b)<<1)|(((a^b)&(a^r))>>63);}
static uint64_t flags_add(uint64_t a,uint64_t b){uint64_t r=a+b;return((r>>63)<<3)|((r==0)<<2)|((r<a)<<1)|((~(a^b)&(a^r))>>63);}
#define RD(off,address,n,dst) do{f->pc=b+(off);if(s->read(s->context,f->pc,(address),(n),&(dst)))return -1;}while(0)
#define WR(off,address,value) do{f->pc=b+(off);if(s->write(s->context,f->pc,(address),(value)))return -1;}while(0)
/* Readable current75300 continuation, through the first actual absent loader
 * protected-range field and its genuine varargs diagnostic wrapper. */
int sptm_counter_setup(uint64_t b,struct cs_frame*f,struct cs_bank*k,const struct cs_services*s,int present){
 if(!present)return 1;
 k->agt_el1=f->x[8];k->agt_el12=f->x[8];k->isb++;k->dsb++;
 f->x[9]=k->ttbr0;RD(0x75330,b+0x5bb38,8,f->x[8]);f->x[8]&=UINT64_C(0xffffffffffff);
 f->nzcv=flags_sub(f->x[9],f->x[8]);if(f->x[9]!=f->x[8])k->ttbr0=f->x[8];
 k->isb++;k->tlbi++;k->dsb++;k->isb++;k->tpidr=f->x[0];
 f->x[8]=b+0xa53f8;RD(0x75360,f->x[8],8,f->x[8]);
 if(f->x[8]&(UINT64_C(1)<<17)){f->pc=b+0x75368;return 4;}
 f->x[8]=1;f->x[8]=f->x[0];RD(0x75384,f->x[8]+0xdc8,2,f->x[8]);
 if(!f->x[8]){RD(0x7538c,f->x[0]+1,1,f->x[8]);if(!f->x[8])f->x[8]=1;/* guarded CPU and discarded MIDR reads */}
 RD(0x753a4,f->x[0]+1,1,f->x[8]);if(f->x[8]){f->pc=b+0x75768;return 4;}
 f->x[8]=b+0x58000;RD(0x753b0,b+0x58810,1,f->x[8]);if(f->x[8]){f->pc=b+0x75754;return 4;}
 f->x[8]=b+0x58000;RD(0x753bc,b+0x58818,8,f->x[9]);
 f->x[10]=f->x[9]-1;f->nzcv=flags_add(f->x[10],2);
 if(!(f->nzcv&2)){f->pc=b+0x753cc;return 4;}
 /* First check rejects both zero and UINT64_MAX without replacing the input. */
 f->x[8]=b+0x7e43;WR(0x7579c,f->sp+8,f->x[9]);WR(0x75890,f->sp,f->x[8]);
 f->x[0]=b+0x7057;f->x[30]=b+0x758a0;f->pc=b+0x94a84;
 uint64_t signed_lr;if(s->pac(s->context,f->x[30],f->sp,&signed_lr))return -1;
 f->x[30]=signed_lr;f->sp-=0x20;
 WR(0x94a8c,f->sp+0x10,f->x[29]);WR(0x94a8c,f->sp+0x18,f->x[30]);
 f->x[29]=f->sp+0x10;f->x[8]=f->x[29]+0x10;WR(0x94a98,f->sp+8,f->x[8]);
 f->x[1]=f->x[29]+0x10;f->x[30]=b+0x94aa4;f->pc=b+0x947d4;return 3;
}
