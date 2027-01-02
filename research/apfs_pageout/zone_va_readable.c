/* New zone VA semantics using the accepted DRBG state, never replaying seed. */
#include "zone_random_seed_readable.c"
typedef struct {
 U runs,pages,guards,mask,lead,bytes,random_calls,counter;
 U samples[64];uint8_t key[32],value[32];
} VaResult;
typedef struct {API *api;U base;VaResult *result;} Generator;
static U next_random(Generator *g){
 VaResult*r=g->result;uint8_t old[32];U n;
 memcpy(old,r->value,32);hmac(r->key,r->value,32,r->value);
 if(!memcmp(old,r->value,32)||r->random_calls>=64)return UINT64_MAX;
 memcpy(&n,r->value,8);update(r->key,r->value,old,0);
 r->counter++;r->samples[r->random_calls++]=n;return n;
}
static U clear_bits(Generator *g,U mask,unsigned pop,unsigned n){
 while(n--){
  unsigned bit=(unsigned)(next_random(g)%pop--);U m=mask;
  while(bit--)m&=m-1;
  mask^=1ULL<<__builtin_ctzll(m);
 }
 return mask;
}
static U random_bits(Generator*g,unsigned pop,unsigned width){
 U limit=(1ULL<<width)-1,mask;unsigned current;
 if(3*width/4<=pop){mask=limit;current=width;}
 else if(pop<=width/4){mask=0;current=0;}
 else{
  mask=next_random(g)&limit;current=(unsigned)__builtin_popcountll(mask);
  unsigned d1=current>pop?current-pop:pop-current,opposite=width-current;
  unsigned d2=opposite>pop?opposite-pop:pop-opposite;
  if(d1>d2){current=opposite;mask^=limit;}
 }
 if(current<pop){mask^=limit;mask=clear_bits(g,mask,width-current,pop-current);mask^=limit;}
 else if(pop<current)mask=clear_bits(g,mask,current,current-pop);
 return mask;
}
int zone_va_select(API*a,U base,U zone,U first,U chunk,U kma,U submap,VaResult*r){
 uint32_t flags;memset(r,0,sizeof*r);Generator g={a,base,r};
 if(!chunk||chunk>64||submap>6)return -1;
 if(a->read(a->context,zone+0x3c,&flags,4)||
    a->read(a->context,base+0xab2f598,r->key,32)||
    a->read(a->context,base+0xab2f5d8,r->value,32)||
    a->read(a->context,base+0xab2f618,&r->counter,8))return 1;
 r->runs=1;r->pages=chunk;
 if(!(flags&64)&&submap!=6){r->runs=first/1%((chunk+15)/chunk)+1;r->pages=r->runs*chunk;}
 U random=next_random(&g),rnum;
 if(flags&64){rnum=random&511;r->guards=rnum>127;}
 else if(!(flags&0x100000)&&!(kma&0x1000)){
  rnum=random&65535;r->guards=(r->pages>>2)+(rnum<((r->pages&3)<<14));
 }else if(chunk>=2){rnum=(random&63)+65;r->guards=r->runs*rnum/128;}
 else{rnum=random&32767;r->guards=(r->pages>>1)+(rnum<((r->pages&1)<<14));}
 if(!(flags&64)&&submap!=6){
  unsigned count=1;r->mask=1ULL<<(r->runs-1);
  if(!(rnum&3)){r->lead=1;count++;}
  if(r->guards>count)r->mask|=random_bits(&g,(unsigned)r->guards-count,(unsigned)r->runs-1);
  else r->guards=count;
 }else r->mask=r->guards<<(r->runs-1);
 r->bytes=(r->pages+r->guards)<<14;
 if(a->write(a->context,base+0xab2f598,r->key,32)||
    a->write(a->context,base+0xab2f5d8,r->value,32)||
    a->write(a->context,base+0xab2f618,&r->counter,8))return 1;
 return 0;
}

typedef struct {U maximum_pages,range_min,metadata_size,bits_size,denominator,submap_size,owner,count;} Producer;
int zone_va_sizes(API*a,U base,Producer*r){
 U args,phys;char command[256];unsigned i=0;uint16_t ratios[7];
 if(a->read(a->context,base+0x7ad5568,&args,8))return 1;
 do{if(i>=sizeof command-1||a->read(a->context,args+0x6c+i,&command[i],1))return 1;}while(command[i++]);
 /* The retained boot command has no zsize override. A new override needs its
  * own matching parser branch, not a silent default in the readable model. */
 if(strstr(command,"zsize"))return -2;
 if(a->read(a->context,base+0xab9a148,&phys,8)||
    a->read(a->context,base+0xac24000,ratios,sizeof ratios))return 1;
 U max=phys/4+phys/8;if(max<0x7300000)max=0x7300000;if(max>phys/2)max=phys/2;
 r->maximum_pages=max>0x200000000ULL?0x80000:((max>>14)&0xffffffff);
 r->denominator=0;for(unsigned j=0;j<7;j++)r->denominator+=ratios[j];r->denominator&=65535;
 U size=r->denominator?((U)ratios[0]*3ULL<<33)/r->denominator:0;
 size=(size+0x3fff)&0xfffffffffc000ULL;
 r->range_min=0xfffffe1fffffc000ULL-size;r->metadata_size=0x1820000;
 r->bits_size=((r->maximum_pages<<7)+0x3fff)&0xffffffc000ULL;
 return a->write(a->context,base+0x79d3b80,&r->maximum_pages,8)||
  a->write(a->context,base+0xac1be10,&r->range_min,8)||
  a->write(a->context,base+0xac1bdf8,&r->metadata_size,8)||
  a->write(a->context,base+0xac1be00,&r->bits_size,8);
}
int zone_va_submap_lock(API*a,U base,U index,U*map){
 uint16_t type;
 if(a->read(a->context,base+0x79d3b40+index*8,map,8))return 1;
 return a->read(a->context,*map+10,&type,2);
}

/* vm_map_create_options uses zone15. With the finite retained inventory its
 * empty, cacheless zone follows the same VM-privileged expansion protocol as
 * zone16. The returned object remains pending: the submap lock read faults.
 */
#define VA_TRY(x) do{int rc=(x);if(rc)return rc;}while(0)
static int va_rd(API*a,U address,unsigned width,U*out){
 *out=0;return a->read(a->context,address,out,width);
}
static int va_wr(API*a,U address,unsigned width,U value){
 return a->write(a->context,address,&value,width);
}
static int va_generate(API*a,U base,U*out){
 VaResult r;memset(&r,0,sizeof r);Generator g={a,base,&r};
 VA_TRY(a->read(a->context,base+0xab2f598,r.key,32));
 VA_TRY(a->read(a->context,base+0xab2f5d8,r.value,32));
 VA_TRY(a->read(a->context,base+0xab2f618,&r.counter,8));
 *out=next_random(&g);
 VA_TRY(a->write(a->context,base+0xab2f598,r.key,32));
 VA_TRY(a->write(a->context,base+0xab2f5d8,r.value,32));
 return a->write(a->context,base+0xab2f618,&r.counter,8);
}
int zone_va_map_constructor(API*a,U base,U thread,U entry_sp,VaResult*r,U*first){
 U pmap,zone=base+0xab61a80,self,stats,v,next,free_count,reserve,chunk,submap;
 VA_TRY(va_rd(a,0x17000+0x40,8,&pmap));if(pmap)return -10;
 VA_TRY(va_rd(a,zone,8,&self));VA_TRY(va_rd(a,zone+8,8,&stats));
 if(self!=zone||!stats)return -11;
 VA_TRY(va_rd(a,zone+0x40,8,&v));if(v)return -12;
 VA_TRY(va_rd(a,zone+0xa8,4,&free_count));VA_TRY(va_rd(a,zone+0xb0,4,&reserve));
 if(free_count>reserve/2)return -13;
 VA_TRY(va_rd(a,thread+0xc0,2,&v));if(!(v&4))return -14;
 VA_TRY(va_rd(a,thread+0x1a8,4,&v));VA_TRY(va_wr(a,thread+0x1a8,4,v+1));
 VA_TRY(va_rd(a,zone+0x80,4,&v));next=(v>>24)&255;
 if(next!=((v>>16)&255))return -15;
 VA_TRY(va_wr(a,zone+0x80,4,(uint32_t)(v+0x1000000)));
 VA_TRY(va_rd(a,zone+0x20,8,&v));if(v)return -16;
 U context=entry_sp-0x220;
 VA_TRY(va_wr(a,context,8,0));VA_TRY(va_wr(a,context+8,8,thread));
 VA_TRY(va_wr(a,context+16,8,0));VA_TRY(va_wr(a,context+16,2,0x101));
 VA_TRY(va_wr(a,zone+0x20,8,context));
 VA_TRY(va_wr(a,zone+0x82,1,(uint8_t)(next+1)));
 VA_TRY(va_rd(a,thread+0x1a8,4,&v));VA_TRY(va_wr(a,thread+0x1a8,4,v-1));
 VA_TRY(va_rd(a,zone+0x38,2,&chunk));
 VA_TRY(va_rd(a,base+0x79d69a8+15*4,1,&submap));
 VA_TRY(va_generate(a,base,first));
 VA_TRY(zone_va_select(a,base,zone,*first,chunk,0x5100150,submap,r));
 return zone_va_submap_lock(a,base,submap,&v);
}
int zone_va_submap_register(API*a,U base,Producer*r){
 uint16_t ratios[7];uint32_t count;U low;
 if(a->read(a->context,base+0xac24000,ratios,sizeof ratios)||
    a->read(a->context,base+0xac1be10,&low,8)||
    a->read(a->context,base+0xac68db8,&count,4))return 1;
 U denom=0;for(unsigned j=0;j<7;j++)denom+=ratios[j];denom&=65535;
 if(!denom||!ratios[0]||count>=16)return -2;
 r->submap_size=((U)ratios[0]*0x600000000ULL/denom)&~0x3fffULL;
 /* Actual packing check for the first VM submap: params0x1061f. */
 if(low>low+r->submap_size||low<=base||low+r->submap_size>base+0x1fffffffc0ULL)return -3;
 r->owner=base+0x79d3b40;r->count=(U)count+1;
 uint32_t next=count+1;
 return a->write(a->context,base+0xac68db8,&next,4)||
  a->write(a->context,base+0xac68dc0+count*8,&r->owner,8);
}
