/* Independent C semantics. SHA/HMAC and random placement are the accepted
 * reusable algorithm; no target instruction decoder or successful VM result.
 * Only the actual existing-defaults / own-ticket / VMPRIV branches are used. */
#include "../apfs_pageout/zone_va_readable.c"
#define TRY(x) VA_TRY(x)
static int preempt(API*a,U thread,int delta){
 U v;TRY(va_rd(a,thread+0x1a8,4,&v));return va_wr(a,thread+0x1a8,4,(uint32_t)(v+delta));
}
static int own_ticket(API*a,U zone){
 U lock;TRY(va_rd(a,zone+0x80,4,&lock));
 if((lock>>24)!=((lock>>16)&255))return -2;
 return va_wr(a,zone+0x80,4,(uint32_t)(lock+0x1000000));
}
static int release_ticket(API*a,U zone){
 U owner;TRY(va_rd(a,zone+0x82,1,&owner));return va_wr(a,zone+0x82,1,(uint8_t)(owner+1));
}
int permanent_constructor(API*a,U base,U thread){
 U zone=base+0xab61000,v,used,count,cpu_data,cpu;
 TRY(va_rd(a,zone,8,&v));if(v)return -1;
 TRY(va_rd(a,zone+0x20,8,&v));if(v)return -1;
 TRY(va_rd(a,base+0xab60f06,2,&count));if(count<=1)return -3;
 TRY(preempt(a,thread,1));TRY(va_wr(a,base+0xabe4398,8,thread));
 TRY(va_rd(a,base+0xabe4490,2,&used));TRY(va_wr(a,base+0xabe4490,2,used+1));
 TRY(va_wr(a,base+0xabe4398,8,0));TRY(preempt(a,thread,-1));
 TRY(va_wr(a,zone+0x10,8,base+0x70528e2));
 TRY(va_rd(a,thread+0x1a0,8,&cpu_data));TRY(va_rd(a,cpu_data,2,&cpu));
 TRY(va_wr(a,zone+8,8,base+0xac167d8-(cpu<<14)));
 U size=8,magic=UINT32_MAX/size+1;
 TRY(va_wr(a,zone+0x34,2,size));TRY(va_wr(a,zone+0x38,2,1));
 TRY(va_wr(a,zone+0x28,8,magic));TRY(va_wr(a,zone+0x30,4,magic));
 TRY(va_wr(a,zone+0x3a,2,16384/size));TRY(va_wr(a,zone+0x36,2,0));
 TRY(va_rd(a,zone+0x3c,4,&v));v|=0x200;TRY(va_wr(a,zone+0x3c,4,v));
 v&=~(U)0x400;TRY(va_wr(a,zone+0x3c,4,v));
 v|=0x800;TRY(va_wr(a,zone+0x3c,4,v));
 TRY(va_wr(a,base+0x79d69ac,2,0));
 /* Actual vm.permanent setup callback. */
 v|=0x100;TRY(va_wr(a,zone+0x3c,4,v));TRY(va_wr(a,zone+0x34,2,1));
 TRY(preempt(a,thread,1));TRY(own_ticket(a,zone));
 TRY(va_wr(a,zone,8,zone));TRY(release_ticket(a,zone));
 return preempt(a,thread,-1);
}
int permanent_allocation_head(API*a,U base,U thread){
 U zone=base+0xab61000,head;
 TRY(preempt(a,thread,1));TRY(own_ticket(a,zone));
 return va_rd(a,zone+0x9c,4,&head);
}
int permanent_metadata_entry(API*a,U base){
 U count,map;TRY(va_rd(a,base+0xac68db8,4,&count));
 if(count!=1)return -3;
 return va_rd(a,base+0x79d3b40,8,&map);
}
int permanent_expander(API*a,U base,U thread,U entry_sp){
 U zone=base+0xab61000,v,context=entry_sp-0xe0;
 TRY(va_rd(a,zone+0x20,8,&v));if(v)return -4;
 TRY(va_rd(a,thread+0xc0,2,&v));if(!(v&4))return -5;
 TRY(va_wr(a,context,8,0));TRY(va_wr(a,context+8,8,thread));
 TRY(va_wr(a,context+16,8,0));TRY(va_wr(a,context+16,2,0x101));
 TRY(va_wr(a,zone+0x20,8,context));
 TRY(release_ticket(a,zone));return preempt(a,thread,-1);
}
int permanent_va(API*a,U base,VaResult*r,U*first,U*map,U*kma){
 U zone=base+0xab61000,sec,bits,chunk;
 TRY(va_rd(a,base+0x79d69ac,4,&sec));TRY(va_rd(a,zone+0x3c,4,&bits));
 TRY(va_rd(a,zone+0x38,2,&chunk));
 *kma=(sec&0x4000)?0x1000140:0x140;
 if((sec&255)==6)*kma|=0x8000;
 if(bits&0x100)*kma|=0x100000;
 *kma|=sec&0x2000;if(bits&0x80000000)*kma|=0x4000000;
 *kma|=0x10;
 TRY(va_generate(a,base,first));
 TRY(zone_va_select(a,base,zone,*first,chunk,*kma,sec&255,r));
 return zone_va_submap_lock(a,base,sec&255,map);
}
