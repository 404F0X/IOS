/* Readable fixed-m1n1 descriptor arithmetic and target753b8 consumer.
 * Only headers are read; source images are never assembled or copied. */
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "counter_setup.h"
struct segment {char name[17];uint64_t va,vs,off,size;};
static uint32_t u32(const unsigned char*p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint64_t u64(const unsigned char*p){return u32(p)|(uint64_t)u32(p+4)<<32;}
static uint64_t up(uint64_t n){return (n+0x3fff)&~UINT64_C(0x3fff);}
static struct segment*find(struct segment*s,unsigned n,const char*name){for(unsigned i=0;i<n;i++)if(!strcmp(s[i].name,name))return s+i;return NULL;}
/* lengths ro,rs,rx,bx,rw,le; kind0=XNU,1=SPTM,2=TXM. */
int loader_macho_lengths(const char*path,unsigned kind,uint64_t lengths[6],uint64_t*image_size){
 FILE*f=fopen(path,"rb");if(!f)return -1;
 unsigned char h[32],c[72];struct segment s[64];unsigned ns=0;uint64_t min=UINT64_MAX,max=0;int status=-1;
 if(fread(h,1,32,f)!=32||u32(h)!=0xfeedfacf)goto done;
 uint64_t commands_end=32+u32(h+20);unsigned count=u32(h+16);
 for(unsigned i=0;i<count;i++){
  long pos=ftell(f);if(pos<0||(uint64_t)pos+8>commands_end||fread(c,1,8,f)!=8)goto done;
  unsigned n=u32(c+4);if(n<8||(uint64_t)pos+n>commands_end)goto done;
  if(u32(c)==0x19){
   if(n<72||ns==64||fread(c+8,1,64,f)!=64)goto done;
   struct segment*t=s+ns++;memcpy(t->name,c+8,16);t->name[16]=0;
   t->va=u64(c+24);t->vs=u64(c+32);t->off=u64(c+40);t->size=u64(c+48);
   if(t->va<min)min=t->va;
   if(t->va+t->vs>max)max=t->va+t->vs;
  }
  if(fseek(f,pos+n,SEEK_SET))goto done;
 }
 if(!ns||max<min)goto done;
 *image_size=max-min;memset(lengths,0,6*sizeof(*lengths));
 struct segment*rx=find(s,ns,"__TEXT_EXEC"),*le=find(s,ns,"__LINKEDIT");if(!rx||!le)goto done;
 lengths[2]=rx->size;lengths[5]=*image_size-le->off;
 if(kind==0){
  struct segment*rs=find(s,ns,"__DATA_SPTM"),*bx=find(s,ns,"__TEXT_BOOT_EXEC"),*pi=find(s,ns,"__PRELINK_INFO"),*d=find(s,ns,"__DATA");
  if(!rs||!bx||!pi||!d)goto done;
  lengths[0]=rs->off;lengths[1]=rs->size;lengths[3]=bx->size;lengths[4]=d->off+d->size-pi->off;
 }else if(kind==1){lengths[0]=rx->off;lengths[4]=le->off-rx->off-rx->size;}
 else if(kind==2){struct segment*bx=find(s,ns,"__TEXT_BOOT_EXEC");if(!bx)goto done;lengths[0]=rx->off;lengths[3]=bx->size;lengths[4]=le->off-bx->off-bx->size;}
 else goto done;
 status=0;
 done:fclose(f);return status;
}
int loader_bundle_lengths(const char*path,uint64_t off[2],uint64_t size[2]){
 FILE*f=fopen(path,"rb");if(!f)return -1;unsigned char h[256];int ok=-1;
 if(fread(h,1,sizeof(h),f)!=sizeof(h)||memcmp(h+8,"DNUB",4)||h[14]!=3||h[15]||(u32(h)&0xfc000000)!=0x14000000)goto done;
 if(fseek(f,0,SEEK_END))goto done;
 long end=ftell(f);if(end<0)goto done;
 for(unsigned i=0;i<2;i++){unsigned at=i?0xe0:0x70;off[i]=u64(h+at);size[i]=u64(h+at+8);if(off[i]>(uint64_t)end||size[i]>(uint64_t)end-off[i])goto done;}
 ok=0;
 done:fclose(f);return ok;
}
int loader_assign(uint64_t base,uint64_t capacity,unsigned n,const uint64_t*lengths,uint64_t*bases,uint64_t*used){
 uint64_t cursor=base;if((base|capacity)&0x3fff)return -1;
 for(unsigned i=0;i<n;i++){if(lengths[i]>UINT64_MAX-0x3fff||up(lengths[i])>capacity-(cursor-base))return -1;bases[i]=cursor;cursor+=up(lengths[i]);}
 *used=cursor-base;return 0;
}
static uint64_t addflags(uint64_t a,uint64_t b){uint64_t r=a+b;return((r>>63)<<3)|((r==0)<<2)|((r<a)<<1)|((~(a^b)&(a^r))>>63);}
static uint64_t subflags(uint64_t a,uint64_t b){uint64_t r=a-b;return((r>>63)<<3)|((r==0)<<2)|((a>=b)<<1)|(((a^b)&(a^r))>>63);}
/* Same callback-fault rule as the real engine: stop before later reads. */
int loader_consume_ranges(uint64_t b,struct cs_frame*f,const struct cs_services*s,uint64_t cpu){
 static const unsigned lo_addr[6]={8,9,10,13,15,17},hi_addr[6]={11,12,14,16,0,1};
 static const unsigned lo_reg[6]={9,10,13,15,17,2},hi_reg[6]={10,13,15,17,1,3},tmp_reg[6]={10,12,14,16,0,1},tmp_hi[6]={12,14,16,0,2,4};
 static const unsigned starts[6]={0x753b8,0x753e8,0x75418,0x75448,0x75478,0x754a8};
 for(unsigned i=0;i<6;i++){
  unsigned l=lo_reg[i],h=hi_reg[i],t=tmp_reg[i],th=tmp_hi[i];uint64_t pc=starts[i];
  f->x[lo_addr[i]]=b+0x58000;f->pc=b+pc+4;
  if(s->read(s->context,f->pc,b+0x58818+i*16,8,&f->x[l]))return -1;
  f->x[t]=f->x[l]-1;f->nzcv=addflags(f->x[t],2);
  if(f->nzcv&2)return 1;
  f->x[hi_addr[i]]=b+0x58000;f->pc=b+pc+24;
  if(s->read(s->context,f->pc,b+0x58820+i*16,8,&f->x[h]))return -1;
  f->x[th]=f->x[h]-1;f->nzcv=addflags(f->x[th],2);
  if(f->nzcv&2)return 1;
  f->nzcv=subflags(f->x[l],f->x[h]);if(f->x[l]>f->x[h])return 1;
 }
 /* Actual guarded CPU selection and CTXR constants; next unknown is the
  * cluster/core control register, not a substituted ready/locked value. */
 f->x[2]=1;f->x[4]=cpu;f->x[2]=UINT64_C(0xc000000000aa019a);f->x[3]=UINT64_C(0xc0000000009a02aa);
 f->pc=b+0x754fc;if(s->read(s->context,f->pc,f->x[4]+0xdc8,2,&f->x[5]))return -1;
 f->x[4]=b+0xa5000;f->pc=b+(f->x[5]?0x75508:0x75634);return 2;
}
