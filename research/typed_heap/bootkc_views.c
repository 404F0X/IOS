/* Source rules: kalloc.c fixed fileset walk, comparator and iterators.
 * Inventory/grouping operates on immutable declarations, not live zone state. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
typedef uint64_t U;
typedef struct{U address;uint32_t flags,size,index,member;}Record;
typedef struct{U address;const char*name;const char*signature;uint32_t flags,size,index;}Item;
typedef struct{uint32_t total,fixed_sections,member_count;}Inventory;
typedef struct{uint32_t eligible,data,vm,invalid;uint32_t views[29],unique[29],extra[29];}Summary;
static uint32_t u32(const uint8_t*p){uint32_t n;memcpy(&n,p,4);return n;}
static U u64(const uint8_t*p){U n;memcpy(&n,p,8);return n;}
static int range(U a,U n,U size){return a<=size&&n<=size-a;}
int bootkc_inventory(const uint8_t*raw,U length,const uint16_t*cfg,Record*out,U maximum,Inventory*stats){
 if(!range(0,32,length)||u32(raw)!=0xfeedfacf||u32(raw+12)!=0xc)return -1;
 U pos=32;
 for(uint32_t m=0;m<u32(raw+16);m++){
  if(!range(pos,8,length))return -2;
  uint32_t cmd=u32(raw+pos),sz=u32(raw+pos+4);
  if(sz<8||!range(pos,sz,length))return -3;
  if(cmd==0x80000035){
   U base=u64(raw+pos+16);if(!range(base,32,length)||u32(raw+base)!=0xfeedfacf)return -4;
   U cursor=base+32;uint32_t member=stats->member_count++;
   for(uint32_t j=0;j<u32(raw+base+16);j++){
    if(!range(cursor,8,length))return -5;
    uint32_t c=u32(raw+cursor),n=u32(raw+cursor+4);
    if(n<8||!range(cursor,n,length))return -6;
    if(c==0x19){
     if(n<72)return -7;
     uint32_t nsect=u32(raw+cursor+64);if(n!=72+80*nsect)return -8;
     for(uint32_t k=0;k<nsect;k++){
      const uint8_t*s=raw+cursor+72+80*k;
      if(strncmp((const char*)s,"__kalloc_type",16)||strncmp((const char*)s+16,"__DATA_CONST",16))continue;
      U va=u64(s+32),size=u64(s+40),off=u32(s+48);
      if(size%64||!range(off,size,length))return -9;
      stats->fixed_sections++;
      for(U x=0;x<size;x+=64){
       if(stats->total>=maximum)return -10;
       Record*r=&out[stats->total++];r->address=va+x;r->member=member;
       r->flags=u32(raw+off+x+40);r->size=u32(raw+off+x+44);r->index=UINT32_MAX;
       if(!(r->flags&0x18)){
        unsigned idx=0;while(idx<29&&cfg[idx]<r->size)idx++;
        if(idx==29)return -11;
        r->index=idx;
       }
      }
     }
    }
    cursor+=n;
   }
  }
  pos+=sz;
 }
 return 1;
}
static int cmp(const void*a,const void*b){
 const Item*x=a,*y=b;
 if(x->index!=y->index)return (int)x->size-(int)y->size;
 int c=strcmp(x->signature,y->signature);return c?c:strcmp(x->name,y->name);
}
int bootkc_groups(Item*items,U count,Summary*out){
 U n=0;
 for(U i=0;i<count;i++){
  Item*x=&items[i];if((x->flags&0x60)!=0x60){out->invalid++;continue;}
  if(x->flags&0x10){out->vm++;continue;}
  if(x->flags&8){out->data++;continue;}
  if(!x->name||!x->signature||x->index>=29)return -1;
  items[n++]=*x;
 }
 out->eligible=(uint32_t)n;qsort(items,n,sizeof(*items),cmp);
 uint32_t previous=UINT32_MAX,unique=0,total=0;const char*sig=NULL,*name="";
 for(U i=0;i<n;i++){
  Item*x=&items[i];out->views[x->index]++;
  if(x->index!=previous){
   if(previous!=UINT32_MAX){out->unique[previous]=unique;out->extra[previous]=total-unique;}
   previous=x->index;unique=total=1;sig=x->signature;name=x->name;
  }else if(strncmp(x->signature,sig,strlen(sig))){
   unique++;total++;sig=x->signature;name=x->name;
  }else{
   sig=x->signature;
   if(strlen(name)!=strlen(x->name)||strcmp(name,x->name)){total++;name=x->name;}
  }
 }
 if(previous!=UINT32_MAX){out->unique[previous]=unique;out->extra[previous]=total-unique;}
 return 1;
}
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);}Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int bootkc_prefix(Environment*e,U start,U end,U counter){
 U count,capacity,flags,size,index,buffer;
 LD(872ee64,counter,8,count);LD(872ee6c,K(ac14b20),8,capacity);
 if(count+(end-start)/64>=capacity)return -2;
 for(U view=start;view<end;view+=64){
  LD(872eef8,view+40,4,flags);if((flags&0x60)!=0x60)return -2;
  ST(872ef08,view+40,4,flags|0x8000);
  if(flags&0x10)continue;
  if(flags&8){
   LD(872e688,view+44,4,size);if(size>32768)return -2;
   LD(872e698,K(7ad5e76),2,index);return -2;
  }
  LD(872ef14,view+44,4,size);LD(872ef20,K(ac14b9c)+((size+15)>>4),1,index);
  ST(872ef28,view+44,4,size|index<<24);
  LD(872ef30,K(ac14b10),8,buffer);LD(872ef34,counter,8,count);
  ST(872ef38,buffer+8*count,8,view);LD(872ef3c,counter,8,count);ST(872ef44,counter,8,count+1);
 }
 return 1;
}
