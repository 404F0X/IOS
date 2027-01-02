/* Independent public-XNU-shaped semantics for this vm_map_init component.
 * The supported early path creates reserved zones 15 and 16, using the real
 * startup stats/CPU identity, geometry and ticket-lock publication protocol.
 * No zone element, cache, slab or allocation success is supplied here.
 */
#include <stdint.h>
#include <string.h>
typedef uint64_t u64;
typedef struct {
 void *context;
 int (*read)(void *,u64,void *,u64);
 int (*write)(void *,u64,const void *,u64);
} services;
typedef struct {u64 stop_pc,address,zone,stats,reserve,preemption_before,preemption_after;} result;
typedef struct {services *s;u64 b,thread;result *r;} state;
#define TRY(x) do{int rc_=(x);if(rc_)return rc_;}while(0)
static int rd(state *a,u64 p,unsigned n,u64 *v) {
 uint8_t d[8]={0};*v=0;TRY(a->s->read(a->s->context,p,d,n));
 for(unsigned i=0;i<n;++i)*v|=(u64)d[i]<<(8*i);
 return 0;
}
static int wr(state *a,u64 p,unsigned n,u64 v) {
 uint8_t d[8];for(unsigned i=0;i<n;++i)d[i]=(uint8_t)(v>>(i*8));
 return a->s->write(a->s->context,p,d,n);
}
static int preempt(state *a,int increment) {
 u64 n;TRY(rd(a,a->thread+0x1a8,4,&n));
 if(!increment&&!n)return -10;
 n=(uint32_t)(n+(increment?1:-1));TRY(wr(a,a->thread+0x1a8,4,n));
 /* A zero count would require the AST path, outside this retained caller. */
 return n?0:-11;
}
static int ticket_lock(state *a,u64 p) {
 u64 v;TRY(rd(a,p,4,&v));TRY(wr(a,p,4,(uint32_t)(v+0x1000000)));
 return (v>>24)==((v>>16)&255)?0:-12;
}
static int ticket_unlock(state *a,u64 p) {
 u64 v;TRY(rd(a,p+2,1,&v));TRY(wr(a,p+2,1,(uint8_t)(v+1)));
 return preempt(a,0);
}
static int zone_create_reserved(state *a,u64 id,u64 size,u64 name,int entry_setup) {
 u64 array=a->b+0xab60f40,lock=a->b+0xabe4398,z=array+id*0xc0,v,n;
 TRY(preempt(a,1));TRY(rd(a,lock,8,&v));if(v)return -20;
 /* Successful CASA of the actual unlocked all_zones_lock. */
 TRY(wr(a,lock,8,a->thread));TRY(rd(a,a->b+0xab60f06,2,&n));
 if(n<=37){
  for(u64 i=n;i<38;++i){u64 q=array+i*0xc0;
   TRY(wr(a,q+0x84,4,UINT32_MAX));
   TRY(rd(a,q+0x3c,4,&v));TRY(wr(a,q+0x3c,4,v|0x400));
   TRY(wr(a,q+0x80,4,0x144));TRY(wr(a,q+0x60,4,0x144));
   TRY(wr(a,q+0x50,8,0));TRY(wr(a,q+0x48,8,0));TRY(wr(a,q+0x58,8,q+0x50));
  }
  TRY(wr(a,a->b+0xab60f06,2,38));
 }
 TRY(rd(a,z,8,&v));if(v)return -21;
 TRY(rd(a,a->b+0xabe4490,2,&v));TRY(wr(a,a->b+0xabe4490,2,(uint16_t)(v+1)));
 TRY(wr(a,lock,8,0));TRY(preempt(a,0));
 TRY(rd(a,a->b+0x7a92e04,4,&v));if(v==UINT32_MAX)return -22;
 TRY(wr(a,z+0x10,8,name));TRY(rd(a,array+0x180,8,&v));if(v)return -23;
 u64 cpu;TRY(rd(a,a->thread+0x1a0,8,&cpu));TRY(rd(a,cpu,2,&cpu));
 u64 stats=a->b+0xac167b8+id*32-((u64)(int64_t)(int16_t)cpu<<14);
 TRY(wr(a,z+8,8,stats));
 /* zone_get_min_alloc_granule: both actual sizes choose one 16KiB page. */
 u64 alloc=16384;
 if((32768%size)*100/32768<(16384%size)*100/16384)alloc=32768;
 if(size>4096)return -24;
 TRY(wr(a,z+0x34,2,size));TRY(wr(a,z+0x38,2,alloc>>14));
 u64 magic=UINT32_MAX/size+1;
 TRY(wr(a,z+0x28,8,magic));TRY(wr(a,z+0x30,4,magic));
 TRY(wr(a,z+0x3a,2,alloc/size));TRY(wr(a,z+0x36,2,alloc%size));
 u64 sec=a->b+0x79d69a8+id*4;
 TRY(rd(a,a->b+0x7a92e04,4,&v));if(v==UINT32_MAX)return -25;
 TRY(rd(a,sec,2,&v));TRY(wr(a,sec,2,v|0x4000));
 TRY(rd(a,z+0x3c,4,&v));TRY(wr(a,z+0x3c,4,v|0x80000000));
 TRY(rd(a,sec+1,1,&v));TRY(wr(a,sec,2,v<<8));
 if(entry_setup){
  TRY(rd(a,a->b+0x7a65240,4,&v));
  TRY(wr(a,z+0xb0,4,(uint32_t)((v<<5)+32)&0xffe0));
 }
 TRY(rd(a,sec,2,&v));if((v&0x300)==0x200)return -26;
 TRY(preempt(a,1));TRY(ticket_lock(a,z+0x80));
 /* The actual final publisher: 808a9e0 STR X22,[X22]. */
 TRY(wr(a,z,8,z));TRY(ticket_unlock(a,z+0x80));
 if(entry_setup){a->r->zone=z;a->r->stats=stats;TRY(rd(a,z+0xb0,4,&a->r->reserve));}
 return 0;
}
int map_entry_zone_publish(services *s,u64 base,u64 thread,result *r) {
 memset(r,0,sizeof(*r));state a={s,base,thread,r};
 TRY(rd(&a,thread+0x1a8,4,&r->preemption_before));
 TRY(zone_create_reserved(&a,15,208,base+0x70559c3,0));
 TRY(zone_create_reserved(&a,16,80,base+0x70559c8,1));
 TRY(rd(&a,thread+0x1a8,4,&r->preemption_after));
 r->stop_pc=base+0x87350ec;return 0;
}

/* The retained caller's changed invocation: real LDP of z_self/z_stats,
 * cacheless slow allocation, VM-privileged expansion, then the actual first
 * early_random call for sequestered zone VA. Randomness stays a pending call.
 * entry_sp is the saved vm_map_find_space entry SP, not an invented result.
 */
int map_entry_zone_consume(services *s,u64 base,u64 thread,u64 entry_sp,result *r) {
 memset(r,0,sizeof(*r));state a={s,base,thread,r};u64 z,stats,v,free_count,reserve,cpu;
 TRY(rd(&a,base+0xab61b40,8,&z));TRY(rd(&a,base+0xab61b48,8,&stats));
 r->zone=z;r->stats=stats;
 TRY(rd(&a,thread+0x1a8,4,&r->preemption_before));TRY(preempt(&a,1));
 TRY(rd(&a,z+0x40,8,&v));if(v)return -30;
 TRY(ticket_lock(&a,z+0x80));
 TRY(rd(&a,thread+0x1a0,8,&cpu));TRY(rd(&a,cpu,2,&cpu));
 TRY(rd(&a,z+0xa8,4,&free_count));TRY(rd(&a,z+0xb0,4,&reserve));r->reserve=reserve;
 if(free_count>reserve/2)return -31;
 u64 sec;TRY(rd(&a,base+0x79d69a8+16*4,4,&sec));
 /* Semantic ze, whose lifetime extends across the pending early_random. */
 u64 context=entry_sp-0x1c0;
 TRY(wr(&a,context+8,8,thread));TRY(wr(&a,context+16,8,0));TRY(wr(&a,context,8,0));
 u64 options;TRY(rd(&a,thread+0xc0,2,&options));
 if(!(options&4)){
  TRY(wr(&a,thread+0xc0,2,options|4));TRY(wr(&a,context+18,1,1));
 }
 TRY(wr(&a,context+16,2,0x101));
 TRY(rd(&a,z+0x3d,1,&v));if(v&1)return -32;
 TRY(rd(&a,z+0xa8,4,&free_count));TRY(rd(&a,z+0xb0,4,&reserve));
 if(free_count>reserve)return -33;
 TRY(rd(&a,z+0x8c,4,&free_count));TRY(rd(&a,z+0x84,4,&v));if(free_count>=v)return -34;
 TRY(rd(&a,z+0x20,8,&v));if(v)return -35;
 TRY(wr(&a,z+0x20,8,context));
 TRY(rd(&a,z+0xa4,4,&v));if(v)return -36;
 TRY(rd(&a,base+0x79d69a8+16*4,4,&sec));
 TRY(rd(&a,z+0x3c,4,&v));u64 chunk_pages;TRY(rd(&a,z+0x38,2,&chunk_pages));
 TRY(ticket_unlock(&a,z+0x80));
 TRY(rd(&a,z+0x3c,4,&v));
 if((v&0x40)||(sec&255)==6||chunk_pages!=1)return -37;
 TRY(rd(&a,thread+0x1a8,4,&r->preemption_after));
 r->stop_pc=base+0x81383c4;r->address=context;return 1;
}
