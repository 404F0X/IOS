/* Target142.1 normalized resident acquisition oracle. Reuses the local R22
 * real size-class/magazine implementation, with target internal-list flags.
 * This is an independent C projection, never installed as a guest service.
 * The machine implementation separately covers both WHOLE target functions.
 * Finite domain: ordinary, direct, one-page, pagerless resident mapping,
 * UPL_COPYOUT_FROM|UPL_SET_INTERNAL|UPL_SET_LITE (0x441), uncontended locks.
 * Unsupported states stop with an explicit nonzero status and partial bytes.
 */
#include "acquisition_layout.h"
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t U;
typedef struct {U base,size;unsigned char* data;} Region;
static Region *rs;static size_t nr;static int stop;
static U missing; U acquisition_readable_missing(void){return missing;}
static unsigned char* ptr(U a,size_t n){for(size_t i=0;i<nr;i++)if(a>=rs[i].base&&a-rs[i].base+n<=rs[i].size)return rs[i].data+a-rs[i].base;missing=a;stop=100;return 0;}
static U r(U a,int n){U v=0;unsigned char*p=ptr(a,n);if(p)memcpy(&v,p,n);return v;}
static void w(U a,U v,int n){unsigned char*p=ptr(a,n);if(p)memcpy(p,&v,n);}
#define R(a) r(a,8)
#define D(a) ((uint32_t)r(a,4))
#define W(a,v) w(a,v,8)
#define S(a,v) w(a,v,4)
#define REQUIRE(c,e) do{if(!(c)){stop=e;return 0;}}while(0)
static U alloc(U z,U stats,uint32_t flags,U th,U *allocated){
 U cpu=R(th+0x1a0);uint32_t id=(uint32_t)(int16_t)r(cpu,2);U delta=(U)id<<14;
 S(th+0x1a8,D(th+0x1a8)+1);
 U cache=R(z+0x40)+delta;REQUIRE(R(z+0x40),10);
 uint32_t count=r(cache+4,2);
 if(!count){REQUIRE(r(cache+6,2)&&!R(cache+0x30),11);U a=R(cache+8),b=R(cache+16);count=r(cache+6,2);w(cache+4,count,2);w(cache+6,0,2);W(cache+8,b);W(cache+16,a);}
 U size=r(z+0x34,2);W(stats+delta,R(stats+delta)+size);
 w(cache+4,count-1,2);U slot=R(cache+8)+(U)(count-1)*8;U result=R(slot);W(slot,0);
 uint32_t depth=D(th+0x1a8);REQUIRE(depth,12);S(th+0x1a8,depth-1);REQUIRE(depth!=1||!(r(cpu+0x44,1)&4),13);
 REQUIRE(!(flags&0x2000),14);
 if(!(flags&0x4000)){for(U i=0;i<size;i++)REQUIRE(!r(result+i,1),15);}
 *allocated=size;return result;
}
static U typed(U desc,U size,uint32_t flags,U th){
 U heap=desc,stats,base;
 if(desc&1){U d=desc&~1ULL;uint32_t f=D(d+0x48);heap=(f&8)?0xfffffe0007ad5e60ULL:((f&0x8000)?0xfffffe0007a93b10ULL:0xfffffe00079d6988ULL);stats=R(d+8);base=r(d+0x20,2);if(!base)base=r(heap+0x16,2);}
 else {base=r(heap+0x16,2);stats=R(heap);}
 if(!stats)stats=R(heap);
 U delta=(U)(uint32_t)(int16_t)r(R(th+0x1a0),2)<<14;
 if(r(heap+0x10,1)!=2&&!D(stats+delta+0x1c)){flags|=0x40;base=r(0xfffffe00079d19eeULL,2);}
 U rounded=(flags&0x100)?((size+31)&~31ULL):size;REQUIRE(rounded&&rounded<=32768,20);
 uint32_t index=rounded>32?0:(rounded>16);
 if(rounded>32){uint32_t v=rounded-1,clz=__builtin_clz(v);index=((v>>((30-clz)&31))-2*clz+0x34);}
 U z=0xfffffe000ab60f40ULL+((base+index)&0xffff)*0xc0;
 if(!stats)stats=R(z+8);
 U actual=0,result=alloc(z,stats,flags,th,&actual);if(stop)return 0;
 REQUIRE(!(flags&0x300),21);
 U end=result+actual,need=(size+15)&~15ULL;if(need<16)need=16;
 if((end&0x3fff)||actual!=need){U table=R(0xfffffe00079d3b18ULL);REQUIRE(!(r(table+((result>>14)&0xffffffffULL)*16,2)&0x400),22);}
 return result;
}
static U upl_create(uint32_t flags,U length,U th){
 REQUIRE(length<=0xffffc000ULL,30);uint32_t rounded=(uint32_t)length+0x3fff,n=rounded>>14;
 U up=typed(0xfffffe0007aeb181ULL,(flags&1)?0x90+8*n:0x90,4,th);if(stop)return 0;
 uint32_t f=0x200|((flags&1)<<4);
 if(flags&2){f|=0x100;if(n){U bitmap=typed(0xfffffe0007ad5e60ULL,((n+63)>>3)&0xfff8,4,th);if(stop)return 0;W(up+0x88,bitmap);}}
 S(up+0x18,f);S(up+0x10,1);S(up,0x22000000);S(up+4,D(0xfffffe000ab410d8ULL));W(up+8,0);
 S(0xfffffe000ab410e4ULL,D(0xfffffe000ab410e4ULL)+1);REQUIRE(!(D(0xfffffe000ab410d8ULL)&0x80000000),31);
 REQUIRE(!(flags&~3),32);REQUIRE(!D(0xfffffe000ab5daf0ULL),33);return up;
}
static U release_work(U desc,U work,U th){
 U zone=R(desc),base=0xfffffe000ab60f40ULL,diff=zone-base;
 REQUIRE(zone>=base&&(diff>>7)<0x40b,50);
 U table=R(0xfffffe00079d3b18ULL);uint32_t zi=r(table+((work>>14)&0xffffffffULL)*16,2)&0x3ff;
 REQUIRE(base+zi*0xc0==zone,51);
 U size=r(zone+0x34,2);unsigned char*b=ptr(work,size);REQUIRE(b,100);memset(b,0,size);
 REQUIRE(R(0xfffffe00079d3ab0ULL)<=work&&work<R(0xfffffe00079d3ab8ULL),52);
 U off=(work&0x3fff)-r(zone+0x36,2);uint32_t reciprocal=D(zone+0x30);REQUIRE((uint32_t)(reciprocal*off)<reciprocal,53);
 S(th+0x1a8,D(th+0x1a8)+1);U delta=(U)(uint32_t)(int16_t)r(R(th+0x1a0),2)<<14,stats=R(desc+8)+delta;
 W(stats+8,R(stats+8)+size);U cache=R(zone+0x40)+delta;REQUIRE(R(zone+0x40),54);
 uint32_t n=r(cache+6,2),cap=r(0xfffffe00079d67b8ULL,2);REQUIRE(n<cap,55);
 w(cache+6,n+1,2);W(R(cache+0x10)+8*n,work);S(th+0x1a8,D(th+0x1a8)-1);return 1;
}
/* Finite actual ordinary resident/pagerless transaction. Unsupported branches
 * stop with their partial state retained; they never become successful returns.
 * Guest bytes are shared across calls, including magazine, object, UPL and page. */
static int resident_producer(Region*regions,size_t count,U *a,U th,U *ret){
 rs=regions;nr=count;stop=0;U obj=a[0],offset=a[1],length=a[2],out=a[3],info=a[4],cnt=a[5],flags=a[6];
 if(flags>>40){*ret=0x12;return 0;}
 /* Supported ordinary one-resident-page branch; no fault/pager/pmap/device path. */
 if(flags!=0x441||!length||length>0x4000||(offset&0x3fff)||R(obj+0x38)||R(obj+0x60)||(D(obj+0x7c)&0x1000800))return 1;
 if((D(obj+0x7c)&0x18000)!=0x8000||D(obj+0xac)&0x800000)return 2;
 U work,sz;work=alloc(R(0xfffffe0007ad7d60ULL),R(0xfffffe0007ad7d68ULL),5,th,&sz);if(stop)return stop;
 W(work+0x200,th);U up=upl_create(3,0x4000,th);if(stop)return stop;
 info=up+0x90;
 if(info)S(info+4,D(info+4)&~0x10U);
 W(out,up);W(up+0x38,obj);W(up+0x20,offset);S(up+0x28,length);
 uint32_t lock=D(obj+0x10);if(lock&0xdffff)return 3;
 if(lock&0x400000)S(th+0x204,D(th+0x204)+1);else if(!D(th+0x1a8))return 4;
 S(obj+0x10,lock|0x80000);S(obj+0x14,D(th+0x4a0));S(obj+0x78,D(obj+0x78)+1);if(!D(obj+0x78))return 5;
 S(obj+0x7c,D(obj+0x7c)|0x100000);if(D(obj+0x70)==4)S(obj+0x70,2);
 S(work+8,0);U page=R(obj+0x20);if(!D(obj+0x2c)||!page||R(page+0x18)!=offset)return 6;
 uint32_t pf=D(page+0x2c);if(pf&0x10c11)return 7;
 uint32_t physical;U first=R(0xfffffe00079d88e0ULL),last=R(0xfffffe000ab81af0ULL);
 if(first<=page&&page<last)physical=(uint32_t)(((page-first)>>4)*0xaaaaaaabU+D(0xfffffe000ab81af8ULL));
 else physical=D(page+0x30);
 if((D(page+0x24)&0xf0000)!=0x20000)return 8;
 S(page+0x2c,pf|1);S(up+0x18,D(up+0x18)|0x10000);
 U bm=R(up+0x88);W(bm,R(bm)|1);if(physical>D(up+0x58))S(up+0x58,physical);
 if(info){S(info,physical);uint32_t v=D(info+4);v=(v&~1U)|((pf>>9)&1);v=(v&~2U)|((pf>>9)&2);v=(v&~4U)|((pf>>10)&4);v=(v&0xfffbffe7U)|((pf>>11)&8);v=(v&0xffffffcfU);v=(v&~0x3c0U)|((pf>>12)&0x3c0);v=(v&~0x3c00U)|((pf>>12)&0x3c00);v=(v&0xfff43fffU)|((pf>>12)&0x3c000);S(info+4,v);}
 if(pf&0x20)return 9;
 if(cnt&&D(cnt)>1)S(cnt,1);
 S(obj+0x14,0);S(obj+0x10,lock);if(lock&0x400000)S(th+0x204,D(th+0x204)-1);
 W(work+0x200,0);release_work(0xfffffe0007ad7d60ULL,work,th);if(stop)return stop;*ret=0;return 0;
}


/* Map lookup, compressed object decoding, true-share transition and references
 * correspond to 80fb0a4..80fbb78. The object/UPL producer is called directly;
 * there is no injected service result or supplied finished UPL.
 */
int vm_map_create_upl_resident_readable(Region*regions,size_t count,U*a,U th,U*ret){
 rs=regions;nr=count;stop=0;
 U map=a[0],address=a[1],sizep=a[2],out=a[3],info=a[4],cnt=a[5],flagp=a[6];
 U flags=R(flagp);uint32_t length=D(sizep),ml=D(map+8);
 if(flags>>40){*ret=18;return 0;}
 if(!out){*ret=4;return 0;}
 if(flags!=0x441||r(map+0x34,2)!=14||info)return 401;
 if(ml&~0x40ffffU||(ml&0xffff)==0xffff)return 402;
 if(!(ml&0x400000)&&!D(th+0x1a8))return 403;
 if(ml&0x400000)S(th+0x204,D(th+0x204)+1);
 S(map+8,ml+1);
 U node=R(map+0x38),entry=0;
 for(unsigned depth=0;node;depth++){
  if(depth==64)return 404;
  if(R(node-0x10)>address){node=R(node);continue;}
  entry=node-0x20;if(R(entry+0x18)>address)break;
  node=R(node+8);entry=0;
 }
 if(!entry){S(map+8,ml);*ret=5;return 0;}
 U available=R(entry+0x18)-address;
 if(available<length){length=available;S(sizep,length);}
 U packed=R(entry+0x38);
 if((packed&2)||D(entry+0x48)!=0x100||!length||length>0x4000)return 405;
 U object=(packed>>32)?(0xfffffe0000000000ULL|((packed>>32)<<6)):0;
 if(!object||R(object+0x18)>length)return 406;
 W(flagp,((D(object+0x7c)>>12)&1)|((r(object+0x7f,1)&1)?2:0));
 uint32_t lock=D(object+0x10);
 if(lock&0xdffff)return 407;
 if(lock&0x400000)S(th+0x204,D(th+0x204)+1);
 else if(!D(th+0x1a8))return 408;
 S(object+0x10,lock|0x80000);S(object+0x14,D(th+0x4a0));
 uint32_t state=D(object+0x7c);
 if(!(state&0x1100000)){S(object+0x7c,state|0x100000);if(D(object+0x70)==4)S(object+0x70,2);}
 S(object+0x28,D(object+0x28)+1);
 S(object+0x14,0);S(object+0x10,lock);
 if(lock&0x400000)S(th+0x204,D(th+0x204)-1);
 S(map+8,ml);if(ml&0x400000)S(th+0x204,D(th+0x204)-1);
 U args[8]={object,address+(R(entry+0x40)&~4095ULL)-R(entry+0x10),length,out,info,cnt,flags,a[7]};
 U result=~0ULL;int rc=resident_producer(regions,count,args,th,&result);if(rc)return rc;
 /* Ordinary vm_object_deallocate shared-lock branch, retained refs>=3. */
 if(D(object+0x28)<3||R(0xfffffe000ab5d048ULL)==object)return 409;
 S(object+0x28,D(object+0x28)-1);
 W(0xfffffe000ab5cfe0ULL,R(0xfffffe000ab5cfe0ULL)+1);
 *ret=result;return stop;
}
