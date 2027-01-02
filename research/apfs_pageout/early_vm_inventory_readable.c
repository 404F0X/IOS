/* Public-XNU-shaped early static-zone inventory and buddy bitmap writer.
 * The target compiler folds the three early object-size calculations and
 * zone_early_mem_init into vm_map_steal_memory; no physical allocator result
 * or zone element is supplied to that target invocation.
 */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef struct {void*context;int(*read)(void*,U,void*,U);int(*write)(void*,U,const void*,U);} API;
#define TRY(x) do{int rc=(x);if(rc)return rc;}while(0)
static int rd(API*a,U p,unsigned n,U*v){*v=0;return a->read(a->context,p,v,n);}
static int wr(API*a,U p,unsigned n,U v){return a->write(a->context,p,&v,n);}

static int buddy_init(API*a,U base){
 U size=0x4000;
 /* sizeof(header)=0x100, sizeof(meta)=0xb8; granule8, max-order10. */
 for(int order=10;order>=0;order--){
  U bytes=8ULL<<order;if(size<0x1b8+bytes)continue;
  size-=bytes;U offset=size/8,node=(offset>>order)+(1ULL<<(11-order))-1;
  U parent=(node-1)/2,bits=base+(parent/64)*8,v;
  TRY(rd(a,bits,8,&v));TRY(wr(a,bits,8,v^(1ULL<<(parent%64))));
  U chain=base+size,head=base+0x108+order*8,head_index=(head-base)/8;
  U index=(chain-base)/8,next,prev;TRY(rd(a,head,4,&next));
  if(next){TRY(rd(a,base+next*8+4,4,&prev));if(prev!=head_index)return -2;
   TRY(wr(a,base+next*8+4,4,index));}
  TRY(wr(a,chain,4,next));TRY(wr(a,chain+4,4,head_index));TRY(wr(a,head,4,index));
 }
 return 0;
}
int early_vm_static_inventory(API*a,U k){
 U maps=k+0xac28000,bits=k+0xac20000,meta=k+0xac1be20;
 uint32_t packed=(uint32_t)(maps>>14);
 TRY(wr(a,k+0xac68d90,8,0x4000));TRY(wr(a,k+0xac68da0,8,0x4000));
 TRY(wr(a,k+0xac68db0,8,0x4000));
 TRY(wr(a,k+0x79d3b18,8,meta-(U)packed*16));
 TRY(wr(a,k+0x79d3ab0,8,maps));TRY(wr(a,k+0x79d3ab8,8,maps+0xc000));
 TRY(wr(a,k+0x79d3ae0,8,bits));TRY(wr(a,k+0x79d3ae8,8,bits+0x4000));
 TRY(wr(a,bits+0x100,4,1));TRY(wr(a,bits+0x104,4,1));
 TRY(buddy_init(a,bits));
 TRY(wr(a,k+0xac68d88,8,maps));TRY(wr(a,k+0xac68d98,8,maps+0x4000));
 return wr(a,k+0xac68da8,8,maps+0x8000);
}

static int preempt(API*a,U thread,int delta){
 U n;TRY(rd(a,thread+0x1a8,4,&n));if(!n&&delta<0)return -3;
 return wr(a,thread+0x1a8,4,(uint32_t)(n+delta));
}
static int zone_lock(API*a,U z,U thread){
 U n;TRY(preempt(a,thread,1));TRY(rd(a,z+0x80,4,&n));
 if((n>>24)!=((n>>16)&255))return -4;
 return wr(a,z+0x80,4,(uint32_t)(n+0x1000000));
}
static int zone_unlock(API*a,U z,U thread){
 U n;TRY(rd(a,z+0x82,1,&n));TRY(wr(a,z+0x82,1,(uint8_t)(n+1)));
 return preempt(a,thread,-1);
}
static int zone_create(API*a,U k,U thread,U id,U size,U name,int vm){
 U z=k+0xab60f40+id*0xc0,v,cpu,sec=k+0x79d69a8+id*4;
 TRY(preempt(a,thread,1));TRY(rd(a,k+0xabe4398,8,&v));if(v)return -5;
 TRY(wr(a,k+0xabe4398,8,thread));TRY(rd(a,z,8,&v));if(v)return -6;
 TRY(rd(a,k+0xabe4490,2,&v));TRY(wr(a,k+0xabe4490,2,(uint16_t)(v+1)));
 TRY(wr(a,k+0xabe4398,8,0));TRY(preempt(a,thread,-1));
 TRY(wr(a,z+0x10,8,name));TRY(rd(a,thread+0x1a0,8,&cpu));TRY(rd(a,cpu,2,&cpu));
 TRY(wr(a,z+8,8,k+0xac167b8+id*32-((U)(int64_t)(int16_t)cpu<<14)));
 U alloc=16384;
 if((32768%size)*100/32768<(16384%size)*100/16384)alloc=32768;
 U magic=UINT32_MAX/size+1;
 TRY(wr(a,z+0x34,2,size));TRY(wr(a,z+0x38,2,alloc>>14));
 TRY(wr(a,z+0x28,8,magic));TRY(wr(a,z+0x30,4,magic));
 TRY(wr(a,z+0x3a,2,alloc/size));TRY(wr(a,z+0x36,2,alloc%size));
 TRY(rd(a,sec,2,&v));TRY(wr(a,sec,2,v|0x4000));
 TRY(rd(a,z+0x3c,4,&v));TRY(wr(a,z+0x3c,4,v|0x80000000));
 if(vm){TRY(rd(a,sec,2,&v));TRY(wr(a,sec,2,v&0xff00));}
 if(id==17)TRY(wr(a,z+0xb0,4,16384/size));
 TRY(zone_lock(a,z,thread));TRY(wr(a,z,8,z));return zone_unlock(a,z,thread);
}
static U buddy_node(U offset,unsigned order){return(offset/8>>order)+(1ULL<<(11-order))-1;}
static int flip_node(API*a,U base,U node){
 U v,p=base+node/64*8;TRY(rd(a,p,8,&v));return wr(a,p,8,v^(1ULL<<(node%64)));
}
static int buddy_push(API*a,U base,U block,unsigned order){
 U head=base+0x108+order*8,index=(block-base)/8,next,prev;
 TRY(rd(a,head,4,&next));
 if(next){TRY(rd(a,base+next*8+4,4,&prev));if(prev!=(head-base)/8)return -7;
  TRY(wr(a,base+next*8+4,4,index));}
 TRY(wr(a,block,4,next));TRY(wr(a,block+4,4,(head-base)/8));return wr(a,head,4,index);
}
static int buddy_allocate(API*a,U base,unsigned order,U*out){
 unsigned cur=order;U index,next,prev;
 do{if(cur>10)return -8;TRY(rd(a,base+0x108+cur*8,4,&index));if(index)break;cur++;}while(1);
 U block=base+index*8,head=base+0x108+cur*8;
 TRY(rd(a,block,4,&next));TRY(rd(a,block+4,4,&prev));if(prev!=(head-base)/8)return -9;
 TRY(wr(a,head,4,next));if(next)TRY(wr(a,base+next*8+4,4,prev));
 U node=buddy_node(block-base,cur);TRY(flip_node(a,base,(node-1)/2));
 while(cur>order){cur--;TRY(flip_node(a,base,node));node=node*2+1;
  TRY(buddy_push(a,base,block+(8ULL<<cur),cur));}
 *out=block;return 0;
}
static int cram_page(API*a,U k,U thread,U id,U memory){
 U z=k+0xab60f40+id*0xc0,mbase,size,tail,elems,flags,chunk,v;
 uint8_t zero[16384]={0};TRY(a->write(a->context,memory,zero,sizeof zero));
 TRY(rd(a,z+0x34,2,&size));TRY(rd(a,z+0x36,2,&tail));
 TRY(rd(a,z+0x38,2,&chunk));TRY(rd(a,z+0x3a,2,&elems));TRY(rd(a,z+0x3c,4,&flags));
 if(chunk!=1||(flags&0x20000140)||elems<=32)return -10;
 U count=(16384-tail)/size,packed=(uint32_t)(memory>>14);
 TRY(rd(a,k+0x79d3b18,8,&mbase));U meta=mbase+packed*16;
 TRY(rd(a,meta,2,&v));TRY(wr(a,meta,2,(v&0x400)|id|0x1000));
 TRY(wr(a,meta+2,2,1));TRY(wr(a,meta+4,4,0));TRY(wr(a,meta+8,8,0));
 U bbase;TRY(rd(a,k+0x79d3ae0,8,&bbase));unsigned order=0;
 for(U n=(elems-1)/64;n;n>>=1)order++;
 U bits,lock;TRY(rd(a,k+0xabe43b0,8,&lock));if(lock)return -11;
 TRY(rd(a,thread+0x4a0,4,&v));TRY(wr(a,k+0xabe43b0,8,v));
 TRY(buddy_allocate(a,bbase,order,&bits));TRY(wr(a,k+0xabe43b0,4,0));
 for(U i=0;i<(1ULL<<order);i++){
  U word=i<count/64?UINT64_MAX:(i==count/64&&count%64?(1ULL<<(count%64))-1:0);
  TRY(wr(a,bits+i*8,8,word));}
 TRY(wr(a,meta+4,4,(bits-bbase)/8+((U)order<<29)));
 TRY(zone_lock(a,z,thread));TRY(rd(a,z+0x9c,4,&v));if(v)return -12;
 TRY(wr(a,meta+8,4,0));TRY(wr(a,meta+12,4,(z+0x9c-(k+0xab28000)+4)>>2));
 TRY(wr(a,z+0x9c,4,packed));
 for(unsigned off=0xa8;off<=0xac;off+=4){TRY(rd(a,z+off,4,&v));TRY(wr(a,z+off,4,(uint32_t)(v+count)));}
 TRY(rd(a,z+0x8c,4,&v));U wired=v+1;TRY(wr(a,z+0x8c,4,wired));
 TRY(rd(a,z+0x94,4,&v));TRY(wr(a,z+0x94,4,v+1));
 TRY(rd(a,z+0x88,4,&v));if(v<wired)TRY(wr(a,z+0x88,4,wired));
 TRY(rd(a,k+0xab56ae8,8,&v));TRY(wr(a,k+0xab56ae8,8,v+1));return zone_unlock(a,z,thread);
}
int early_vm_cram_inventory(API*a,U k,U thread){
 TRY(zone_create(a,k,thread,17,32,k+0x70559d7,1));
 TRY(zone_create(a,k,thread,18,72,k+0x70559e4,0));
 for(U id=15;id<=17;id++){
  U mem;TRY(rd(a,k+0xac68d88+(id-15)*16,8,&mem));TRY(cram_page(a,k,thread,id,mem));}
 U v;TRY(rd(a,k+0xab5dbfc,4,&v));TRY(wr(a,k+0xab5dbfc,4,(uint32_t)(v-3)));
 TRY(rd(a,k+0xab81d94,4,&v));TRY(wr(a,k+0xab81d94,4,(uint32_t)(v-3)));
 TRY(rd(a,k+0x79d6730,4,&v));if(v)TRY(wr(a,k+0xab5cfa0,8,0x1b8e));
 uint8_t before[16],mask[16];
 TRY(a->read(a->context,k+0xabe98f0,before,16));TRY(a->read(a->context,k+0x700ea60,mask,16));
 for(unsigned i=0;i<16;i++)before[i]|=mask[i];
 return a->write(a->context,k+0xabe98f0,before,16);
}

static int bool_bits(API*a,U bg,U thread,unsigned width,U*out){
 uint32_t seed[4],carry,buffer[2];unsigned index=0;U bits=0;
 TRY(a->read(a->context,bg,seed,sizeof seed));TRY(a->read(a->context,bg+0x10,&carry,4));
 TRY(a->read(a->context,bg+0x28,buffer,sizeof buffer));
 for(unsigned bit=0;bit<width;bit++){
  while(index<2&&!buffer[index])index++;
  if(index==2){
   U owner;TRY(rd(a,bg+0x18,8,&owner));if(owner)return -20;
   TRY(preempt(a,thread,1));TRY(wr(a,bg+0x18,8,thread));
   for(unsigned i=0;i<2;i++){
    seed[1]^=seed[1]<<5;seed[1]^=seed[1]>>7;seed[1]^=seed[1]<<22;
    uint32_t sum=seed[2]+seed[3]+carry;seed[2]=seed[3];carry=sum>>31;
    seed[3]=sum&0x7fffffff;seed[0]+=1411392427u;buffer[i]=seed[0]+seed[1]+seed[3];}
   TRY(a->write(a->context,bg,seed,sizeof seed));TRY(a->write(a->context,bg+0x10,&carry,4));
   TRY(wr(a,bg+0x18,8,0));TRY(preempt(a,thread,-1));index=0;
  }
  bits=(bits<<1)|(buffer[index]&1);buffer[index]>>=1;
 }
 TRY(a->write(a->context,bg+0x28,buffer,sizeof buffer));*out=bits;return 0;
}
static int allocate_one(API*a,U k,U thread,U id,U*out){
 U z=k+0xab60f40+id*0xc0,stats,size,off,count,reserve,pva,mbase,bitmap,bbase,rr,cpu;
 TRY(rd(a,z+8,8,&stats));TRY(rd(a,z+0x34,2,&size));TRY(rd(a,z+0x36,2,&off));
 TRY(rd(a,z+0x3a,2,&count));TRY(rd(a,z+0xa8,4,&reserve));if(!reserve)return -21;
 TRY(zone_lock(a,z,thread));TRY(rd(a,thread+0x1a0,8,&cpu));TRY(rd(a,cpu,2,&cpu));
 if(cpu)return -22;
 U random;TRY(bool_bits(a,k+0xabe4498+cpu*0x30,thread,8,&random));
 TRY(rd(a,stats+0x18,4,&rr));rr=(uint32_t)(rr+random)%count;
 TRY(wr(a,stats+0x18,4,rr));
 TRY(rd(a,z+0x9c,4,&pva));TRY(rd(a,k+0x79d3b18,8,&mbase));U meta=mbase+pva*16;
 TRY(rd(a,meta+4,4,&bitmap));TRY(rd(a,k+0x79d3ae0,8,&bbase));
 U bits=bbase+(bitmap&0xfffffff)*8,start=rr+1,words=1ULL<<(bitmap>>29);
 U index=start/64,word,masked=0;
 if(start%64){TRY(rd(a,bits+index*8,8,&word));masked=word&(UINT64_MAX<<(start%64));}
 if(!masked){
  if(start%64)index++;
  for(U i=0;i<words;i++,index++){
   if(index>=words)index=0;
   TRY(rd(a,bits+index*8,8,&word));if(word){masked=word;break;}}
 }
 if(!masked)return -23;
 U selected=index*64+__builtin_ctzll(masked);
 TRY(wr(a,bits+index*8,8,word^(1ULL<<(selected%64))));TRY(wr(a,stats+0x18,2,selected));
 U v;TRY(rd(a,meta+2,2,&v));TRY(wr(a,meta+2,2,(uint16_t)(v+size)));
 TRY(wr(a,z+0xa8,4,reserve-1));TRY(rd(a,stats,8,&v));TRY(wr(a,stats,8,v+size));
 TRY(zone_unlock(a,z,thread));
 *out=((U)(int64_t)(int32_t)pva<<14)+off+selected*size;
 return 0;
}
typedef struct{U map,holes;} Created;
int early_vm_create_map(API*a,U k,U thread,U length,Created*r){
 U pmap,v;TRY(rd(a,0x17040,8,&pmap));if(pmap)return -24;
 TRY(allocate_one(a,k,thread,15,&r->map));U map=r->map;
 TRY(wr(a,map+0x10,8,map+0x10));TRY(wr(a,map+0x18,8,map+0x10));
 TRY(wr(a,map+0x38,8,0));TRY(wr(a,map+0x36,2,0));TRY(wr(a,map+0x34,2,14));
 TRY(wr(a,map+0x50,8,INT64_MAX));TRY(wr(a,map+0x58,8,INT64_MAX));
 TRY(wr(a,map+0x60,8,0xfc0000000ULL));TRY(wr(a,map+0x70,4,1));
 TRY(wr(a,map+0x40,8,0));TRY(wr(a,map+0x20,8,0));TRY(wr(a,map+0x28,8,length));
 TRY(wr(a,map+0xc0,8,map+0x10));TRY(wr(a,map+0xb0,8,map+0x10));
 TRY(wr(a,map+0xc8,4,0x40000));
 TRY(allocate_one(a,k,thread,17,&r->holes));U hole=r->holes;
 TRY(wr(a,hole+0x10,8,0));TRY(wr(a,hole+0x18,8,length));
 TRY(wr(a,map+0xb8,8,hole));TRY(wr(a,map+0xc0,8,hole));
 TRY(wr(a,hole,8,hole));TRY(wr(a,hole+8,8,hole));
 TRY(wr(a,map+0xc8,4,0x40080));TRY(wr(a,map+0xcc,4,0));
 uint8_t lock[8];TRY(a->read(a->context,k+0x700da10,lock,8));
 TRY(a->write(a->context,map,lock,8));TRY(wr(a,map+8,2,0));
 TRY(rd(a,k+0x79d672c,4,&v));TRY(wr(a,map+10,2,0x42^((v>>15)&2)));
 TRY(wr(a,map+12,4,0));TRY(rd(a,k+0xab40bc0,4,&v));TRY(wr(a,k+0xab40bc0,4,(uint32_t)(v+1)));
 TRY(rd(a,k+0xab40bb0,4,&v));if(v&0x80000000){TRY(rd(a,k+0xab40bac,4,&v));TRY(wr(a,k+0xab40bac,4,(uint32_t)(v+1)));}
 /* kmem_suballoc's extra reference is consumed by vm_map_enter on success. */
 return wr(a,map+0x70,4,2);
}

/* vm_map_enter's actual fixed-submap fast path, through its range rejection
 * and the KMS_NOFAIL caller. Other policies require their own real resources.
 * errno is calculated from the map bounds, never supplied as an input. */
typedef struct{U error,panic_pc,end;} EnterResult;
int early_vm_enter_fixed_submap(API*a,U k,U thread,U parent,U child,U start,
 U length,U flags,U kms,EnterResult*r){
 U min,max,shift,child_shift,pmap,lock,kind,tid,stamp;
 if(flags!=0x1c000000c004081ULL||!(kms&1))return -30;
 TRY(rd(a,parent+0x40,8,&pmap));if(pmap)return -31;
 TRY(rd(a,parent+0x34,2,&shift));TRY(rd(a,child+0x34,2,&child_shift));
 if(shift!=child_shift||shift!=14||!length)return -32;
 if((start|length)&((1ULL<<shift)-1))return -33;
 TRY(rd(a,parent+0x20,8,&min));TRY(rd(a,parent+0x28,8,&max));
 TRY(rd(a,parent+0xca,1,&kind));if(kind&8)return -34;
 TRY(rd(a,parent+10,2,&kind));
 if(!(kind&64)){U preempt;TRY(rd(a,thread+0x1a8,4,&preempt));if(!preempt)return -35;}
 TRY(rd(a,parent+8,4,&lock));if(lock&0xdffff)return -36;
 TRY(wr(a,parent+8,4,lock|0x80000));
 TRY(rd(a,thread+0x4a0,4,&tid));TRY(wr(a,parent+12,4,tid));
 r->end=start+length;
 r->error=(start>=r->end||start<min||r->end>max)?1:0;
 /* The retained parent has an empty finite address range. */
 if(!r->error)return -37;
 TRY(rd(a,parent+0xcc,4,&stamp));TRY(wr(a,parent+0xcc,4,(uint32_t)(stamp+1)));
 TRY(wr(a,parent+12,4,0));TRY(wr(a,parent+8,4,lock));
 /* Both local zap lists are empty. vm_map_zap_dispose returns twice; the
  * nofail caller keeps its two child-map references and enters panic. */
 r->panic_pc=k+0x872d078;return 0;
}
