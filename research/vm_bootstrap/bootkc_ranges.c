/* Actual inlined arm_get_bootkc_ranges_from_DT block in arm_vm_init. */
#include "bootkc_ranges.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;bootkc_ranges_result*r;U x[31],sp;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U dt(H*h,U entry,U ret,const U args[6]){
 U x[31];memcpy(x,h->x,sizeof(x));memcpy(x,args,6*sizeof(U));x[30]=ret;secure_dt_result r;
 vm_secure_dt_reference(h->b,entry,x,h->sp,ret,h->profile,h->invoke,h->opaque,&r);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}h->x[0]=r.value;return r.value;
}
static void ranges(H*h){
 put(h,K(8150e04),h->sp+0x50,8,0);put(h,K(8150e04),h->sp+0x58,8,0);put(h,K(8150e0c),h->sp+0x4c,4,0);
 U count=get(h,K(8150e1c),K(abeb8f8),4),pages=0;
 if(!count){U args[6]={0,K(708dc6f),h->sp+0x58,0,0,0};
  if((unsigned)dt(h,K(8700a50),K(8150e38),args)!=1){put(h,K(8150f28),K(7a65470),4,0);put(h,K(8150f2c),K(7a65478),8,0);goto publish;}
  U map=get(h,K(8150e4c),h->sp+0x58,8);
  for(unsigned i=0;i<5;i++){
   U name=get(h,K(8150e74),K(7a64000)+8*i,8),start=get(h,K(8150e78),K(7ad53d8),8),end=get(h,K(8150e7c),K(7ad53e8),8);
   U query[6]={map,name,h->sp+0x50,h->sp+0x4c,start,end-start};U ok=dt(h,K(8700d6c),K(8150e94),query);
   U size=get(h,K(8150e94),h->sp+0x4c,4);if((unsigned)ok!=1||size!=16)continue;
   U range=get(h,K(8150ea4),h->sp+0x50,8),pa=get(h,K(8150ea8),range,8);put(h,K(8150eac),K(abeb8a8)+16*i,8,pa);
   U again=get(h,K(8150eb0),range,8),length=get(h,K(8150eb0),range+8,8),limit=again+length;put(h,K(8150ebc),K(abeb8b0)+16*i,8,limit);
   count=(unsigned)get(h,K(8150ec0),K(abeb8f8),4)+1;put(h,K(8150ec8),K(abeb8f8),4,count);
   pages=(unsigned)(get(h,K(8150ed0),K(abeb8fc),4)+((limit-pa)>>14));put(h,K(8150ed8),K(abeb8fc),4,pages);
  }
  count=get(h,K(8150f34),K(abeb8f8),4);
 }
 put(h,K(8150f44),K(7a65470),4,count);put(h,K(8150f50),K(7a65478),8,K(abeb8a8));pages=get(h,K(8150f54),K(abeb8fc),4);
 h->r->range_count=count;
 publish:put(h,K(8150f5c),K(ab81d98),4,pages);h->r->total_pages=pages;h->r->value=h->x[0];h->r->stop=K(8150f60);
}
/* Actual one-page chain producer. Source page/starts metadata are untouched KC
 * inputs; profile7 executes the original pointer-auth instructions inactive. */
static void fixup_page(H*h){
 U info=h->x[2],page=h->x[3],base=h->x[0],bases=h->x[13];
 U off=get(h,K(a8c8398),info+0x16+page*2,2);
 if(off==0xffff)halt(h,4,K(a8c84fc),K(a8c84fc),0);
 if(off&0x8000)halt(h,4,K(a8c852c),K(a8c852c),0);
 U segment=get(h,K(a8c83a8),info+8,8),pagesize=get(h,K(a8c83ac),info+4,2);
 U a=base+segment+off+(unsigned)((unsigned)page*(unsigned)pagesize),format=get(h,K(a8c83c0),info+6,2);
 for(;;){
  if(format!=8&&format!=11)break;
  U raw=get(h,K(a8c83e8),a,8),collection=get(h,K(a8c83f0),bases+((raw>>30)&3)*8,8);if(!collection)break;
  U value=collection+(raw&0x3fffffff);
  if(raw>>63){U key=(raw>>49)&3;(void)get(h,K(a8c8438),K(a8c8610)+4*key,4);}
  put(h,K(a8c8498),a,8,value);format=get(h,K(a8c849c),info+6,2);
  if(format!=8&&format!=11)break;
  U next=(raw>>51)&0xfff;if(!next)break;a+=next*(format==8?4:1);
 }
 h->r->value=base;h->r->stop=K(a8c84f4);
}
int vm_bootkc_ranges_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,bootkc_ranges_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};if(x)memcpy(h.x,x,sizeof(h.x));
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,entry,profile,0);if(entry==K(8150e04))ranges(&h);else if(entry==K(a8c8394))fixup_page(&h);else halt(&h,4,entry,entry,0);}
 (void)ret;return(int)r->status;
}
