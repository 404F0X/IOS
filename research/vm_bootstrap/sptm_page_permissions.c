/* Real SPTM877A8 permission writer and87100 bootstrap leaf lookup.
 * Algorithm basis: sptm_startup_memory/mapped_view.c:67..122. The actual
 * target access PCs and its early diagnostic branches are retained here.
 * Barriers are architecture actions; no cache/TLB completion is invented. */
#include "sptm_page_permissions.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;sptm_page_permissions_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
typedef struct {U x[31],sp;} F;
static void halt(H*h,unsigned status,U pc,U address,U width){h->r->status=status;h->r->stop=pc;h->r->missing=address;h->r->width=width;longjmp(h->escape,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U first,U second){wr(h,pc,a,8,first);wr(h,pc,a+8,8,second);}
static void lp(H*h,U pc,U a){(void)rd(h,pc,a,8);(void)rd(h,pc,a+8,8);}
static void pending(H*h,U pc,U target,U argument,unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={argument},.defined_argument_mask=mask};
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
}
static U translate(H*h,U pa,unsigned first){
 U flags=rd(h,first?S(87140):S(871f4),S(a53f8),8);
 if(!(flags&0x100)){U base=rd(h,first?S(8729c):S(87244),S(5bb40),8),virtual=rd(h,first?S(872a0):S(87248),S(59220),8);return pa-base+virtual;}
 U count=rd(h,first?S(87154):S(871fc),S(a5a58),4);
 for(U i=0;i<count;i++){
  U row=S(a5a60)+i*24,base=rd(h,first?S(87174):S(87218),row,8);if(pa<base)continue;
  U pages=rd(h,first?S(87180):S(87224),row+16,4);if(pa>=base+(pages<<14))continue;
  return pa-base+rd(h,first?S(87190):S(87234),row+8,8);
 }
 pending(h,first?S(8719c):S(871bc),S(8d558),pa,1);return 0;
}
static U leaf(H*h,const F*f,U va){
 U sp=f->sp-0x70;
 for(unsigned i=0;i<6;i++){unsigned high=28-i*2;pair(h,S(87108)+i*4,sp+0x10+i*16,f->x[i==5?29:high],f->x[i==5?30:high-1]);}
 U flags=rd(h,S(8712c),S(a53f8),8);
 if(flags&0x20000){pair(h,S(8728c),sp,S(cc20),0x20000);pending(h,S(87298),S(94a44),S(cbf5),1);}
 U table=translate(h,rd(h,S(8713c),S(5bb30),8),1),slot=0;
 for(U level=1;level<=3;level++){
  U geometry=S(fc80)+level*0x38,shift=rd(h,S(871c8),geometry+0x10,8),mask=rd(h,S(871c8),geometry+0x18,8);
  slot=table+(U)(uint32_t)((va&mask)>>(shift&63))*8;
  U pte=rd(h,S(871d8),slot,8);if(level==3)break;
  if((pte&3)!=3){slot=0;break;}
  table=translate(h,pte&UINT64_C(0xfffffffff000),0);
 }
 for(unsigned i=0;i<6;i++)lp(h,S(87260)+i*4,sp+0x60-i*16);
 h->r->leaf_slot=slot;return slot;
}
static void barrier(H*h,U pc,U word){
 U out=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,11,pc,word,&out))halt(h,3,pc,word,0);h->r->actions++;
}
static void permissions(H*h,const F*f,U ret){
 U sp=f->sp-0x30,va=f->x[0],attribute=f->x[1];pair(h,S(877b0),sp+0x10,f->x[20],f->x[19]);pair(h,S(877b4),sp+0x20,f->x[29],f->x[30]);
 U flags=rd(h,S(877c4),S(a53f8),8);
 if(!(flags&0x100)){pair(h,S(87864),sp,S(cbd7),0x100);pending(h,S(87870),S(94a44),S(cbaa),1);}
 flags=rd(h,S(877cc),S(a53f8),8);
 if(flags&0x20000){pair(h,S(87880),sp,S(cc20),0x20000);pending(h,S(8788c),S(94a44),S(cbf5),1);}
 F child=*f;child.sp=sp;child.x[19]=va;child.x[20]=attribute;child.x[29]=sp+0x20;child.x[30]=S(877e0);
 U slot=leaf(h,&child,va);
 if(slot){U pte=rd(h,S(877e4),slot,8);
  if((pte&3)==3){pte=rd(h,S(877f4),slot,8);if((uint32_t)attribute>=16)pending(h,S(87898),S(94a84),S(d416),1);
   U attr=((uint32_t)attribute<<4)&0xc0;attr|=(attribute&3)<<53;
   h->r->old_pte=pte;h->r->new_pte=(pte&UINT64_C(0xff9fffffffffff23))|attr;wr(h,S(87820),slot,8,h->r->new_pte);
  }
 }
 barrier(h,S(87824),UINT64_C(0xd5033a9f));
 U root=rd(h,S(8782c),S(5bb30),8);
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=S(8783c),.target=S(86c4c),.return_pc=S(87840),.arguments={root,va,1,1},.defined_argument_mask=15};
 service_table_callee_result r={.status=4,.stop=S(86c4c),.missing=S(86c4c)};
 int ok=h->invoke?h->invoke(h->opaque,c,&r):0;if(!ok||r.status||!r.returned)halt(h,r.status?r.status:4,r.stop?r.stop:S(86c4c),r.missing,r.width);
 memset(c,0,sizeof(*c));barrier(h,S(87840),UINT64_C(0xd5033b9f));barrier(h,S(87844),UINT64_C(0xd5033fdf));
 lp(h,S(87848),sp+0x20);lp(h,S(8784c),sp+0x10);h->r->value=r.value;h->r->returned=1;h->r->stop=ret;
}
int vm_sptm_page_permissions_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_page_permissions_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};F f={.sp=sp};if(x)memcpy(f.x,x,sizeof(f.x));
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,entry,profile,0);
  if(entry==S(877a8))permissions(&h,&f,ret);
  else if(entry==S(87100)){r->value=leaf(&h,&f,f.x[0]);r->returned=1;r->stop=ret;}
  else halt(&h,4,entry,entry,0);
 }
 return(int)r->status;
}
