/* Structured88770 layout entry. Group/cursor semantics reuse boot_layout.c;
 * every actual memory/action PC, call frame and partial write is retained. */
#include "sptm_boot_layout_entry.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_layout_entry_result*r;
 service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv;unsigned profile;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void load_pair(H*h,U pc,U a,U*x,U*y){U first=get(h,pc,a,8),second=get(h,pc,a+8,8);*x=first;*y=second;}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;U r=(a-b)&mask;a&=mask;b&=mask;unsigned sign=width-1;h->nzcv=((r>>sign)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>sign)&1);}
static void tst(H*h,U v){h->nzcv=((v>>63)<<3)|((v==0)<<2);}
static U up32m(U v){return(v+UINT64_C(0x1ffffff))&~UINT64_C(0x1ffffff);}
static U pauth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
static U release_flag(H*h,U pc,U address,U bit){U old=get(h,pc,address,8);put(h,pc,address,8,old|bit);h->r->phase_after=old|bit;return old;}
static void pending(H*h,U pc,U target,U mask){service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)p->arguments[i]=h->x[i];service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,p,&r);halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);}
/* Real87A74 ordinary VA->PA: linear branch or the already published row
 * lookup. A missing row preserves the true87AF4->8C08C dependency. */
static U va_pa(H*h,U va,U ret){
 U caller_sp=h->sp;h->x[0]=va;h->x[30]=ret;
 if(h->profile==8)h->x[30]=pauth(h,17,S(87a74),UINT64_C(0xd503237f),h->x[30],caller_sp);
 h->sp-=0x30;pair(h,S(87a7c),h->sp+0x10,h->x[20],h->x[19]);pair(h,S(87a80),h->sp+0x20,h->x[29],h->x[30]);h->x[29]=h->sp+0x20;h->x[19]=va;
 U flags=get(h,S(87a94),S(a53f8),8),physical=0;unsigned found=0;
 if(!(flags&0x100)){U virt=get(h,S(87b3c),S(59220),8),phys=get(h,S(87b44),S(5bb40),8);physical=va-virt+phys;found=1;}
 else{
  U count=get(h,S(87aa0),S(a5a58),4);
  for(U i=0;i<count;i++){
   U row=S(a5a60)+i*24,first=get(h,S(87ac0),row+8,8);cmp(h,first,va,64);
   if(first<=va){U pages=get(h,S(87acc),row+16,4),end=first+(pages<<14);cmp(h,end,va,64);if(end>va){physical=get(h,S(87adc),row,8)+(va-first);found=1;break;}}
   cmp(h,count-i,1,64);
  }
 }
 if(!found){h->x[0]=get(h,S(87af0),S(5bb30),8);h->x[30]=S(87af8);pending(h,S(87af4),S(8c08c),1);}
 h->x[0]=physical;load_pair(h,S(87b28),h->sp+0x20,&h->x[29],&h->x[30]);load_pair(h,S(87b2c),h->sp+0x10,&h->x[20],&h->x[19]);h->sp=caller_sp;
 if(h->profile==8){U branch=pauth(h,18,S(87b34),UINT64_C(0xd65f0fff),h->x[30],h->sp);if(branch!=ret)halt(h,4,branch,branch,0);}
 return physical;
}
static void group_range(H*h,U row,U group,U bytes){
 h->x[19]=get(h,S(888f4),row+16,8);h->x[20]=group==0x40?S(59230):S(59238);U high=group==0x40?S(59240):S(59248);
 h->x[23]=get(h,S(88904),h->x[20],8);cmp(h,h->x[19],h->x[23],64);
 if(h->x[19]<h->x[23]){put(h,S(88910),h->x[20],8,h->x[19]);h->r->group_updates++;}
 h->x[20]=get(h,S(88914),high,8);h->x[19]+=bytes;cmp(h,h->x[19],h->x[20],64);h->x[23]=S(5b000);
 if(h->x[19]>h->x[20]){put(h,S(88928),high,8,h->x[19]);h->r->group_updates++;}
}
static void descriptors(H*h,U count,U*cursor){
 U group=get(h,S(88860),S(a543c),1)&0x60,isolated=get(h,S(8886c),S(a5e28),8);h->x[25]=S(59230);h->x[24]=S(59248);
 for(U i=0;i<count;i++){
  U row=S(a5418)+i*40,flags=get(h,S(888d4),row+36,1);if(flags&4)goto next;
  U bytes=get(h,S(888dc),row+32,4)<<14,g=flags&0x60;tst(h,g);
  if(g){cmp(h,g,0x60,32);if(g==0x60)halt(h,4,S(89aa0),S(89aa0),0);group_range(h,row,g,bytes);}
  cmp(h,g,group,32);
  if(g!=group){
   if(flags&1){
    if(!i)halt(h,4,S(89ab8),S(89ab8),0);
    U prior=row-40,assigned=get(h,S(88948),prior+24,8),pages=get(h,S(8894c),prior+32,4),end=assigned+(pages<<14);
    *cursor=up32m(end);U gap=*cursor-end,slot=prior+24,j=i;
    while(j){
     h->x[19]=j;h->x[20]=get(h,S(88968),S(a5418)+(U)(uint32_t)j*40+36,1);if(!(h->x[20]&1))break;
     h->x[20]=get(h,S(88970),slot,8)+gap;put(h,S(88978),slot,8,h->x[20]);slot-=40;h->r->shifted++;
     cmp(h,(uint32_t)j,1,32);j=(uint32_t)(j-1);h->x[19]=j;
    }
   }
   *cursor=up32m(*cursor);put(h,S(8898c),S(a5e20),8,*cursor);
  }
  if(flags&8){
   U next_isolated=isolated+UINT64_C(0x10000000);cmp(h,isolated,0,64);isolated=isolated?next_isolated:*cursor;cmp(h,isolated,*cursor,64);
   if(isolated<*cursor){U name=get(h,S(889b4),row,8);pair(h,S(889c0),h->sp,S(d0e7),name);h->x[0]=S(d1df);pending(h,S(889cc),S(94a84),1);}
   put(h,S(888a4),S(a5e28),8,isolated);*cursor=isolated;
  }
  put(h,S(888b0),row+24,8,*cursor);*cursor+=bytes;put(h,S(888b8),S(a5e20),8,*cursor);group=g;h->r->assigned++;
 next:h->r->processed++;cmp(h,i+1,count,64);
 }
 h->r->isolated=isolated;
}
static void prefix(H*h){
 U*x=h->x;h->r->value=x[0];
 if(h->profile==8)x[30]=pauth(h,17,S(88770),UINT64_C(0xd503237f),x[30],h->sp);
 h->sp-=0xb0;pair(h,S(88778),h->sp+0x50,x[28],x[27]);pair(h,S(8877c),h->sp+0x60,x[26],x[25]);pair(h,S(88780),h->sp+0x70,x[24],x[23]);pair(h,S(88784),h->sp+0x80,x[22],x[21]);pair(h,S(88788),h->sp+0x90,x[20],x[19]);pair(h,S(8878c),h->sp+0xa0,x[29],x[30]);x[29]=h->sp+0xa0;
 U flags=get(h,S(8879c),S(a53f8),8);h->r->phase_before=flags;tst(h,(uint32_t)~(uint32_t)flags&3);if((flags&3)!=3)halt(h,4,S(89ad0),S(89ad0),0);
 flags=get(h,S(887ac),S(a53f8),8);if(flags&0x200)halt(h,4,S(89aec),S(89aec),0);
 tst(h,x[0]&0x3fff);if(x[0]&0x3fff)halt(h,4,S(89b08),S(89b08),0);
 tst(h,x[1]&0x3fff);if(x[1]&0x3fff)halt(h,4,S(89b20),S(89b20),0);
 x[21]=x[2];tst(h,x[2]&0x3fff);if(x[2]&0x3fff)halt(h,4,S(89b38),S(89b38),0);
 tst(h,x[3]&0x3fff);if(x[3]&0x3fff)halt(h,4,S(89b50),S(89b50),0);if(x[3]>>46)halt(h,4,S(89b68),S(89b68),0);
 put(h,S(887e4),S(59220),8,x[0]);x[23]=S(5b000);put(h,S(887ec),S(5bb40),8,x[1]);put(h,S(887f8),S(5bb48),8,x[1]+x[3]);x[22]=S(59000);put(h,S(88804),S(593e0),4,x[3]>>14);
 flags=release_flag(h,S(88814),S(a53f8),16);if(flags&16)halt(h,4,S(89b80),S(89b80),0);
 U row_phys=get(h,S(88820),S(a5428),8),phys=get(h,S(88824),S(5bb40),8),virt=get(h,S(88828),S(59220),8),cursor=row_phys-phys+virt;
 x[27]=S(a5000);put(h,S(88838),S(a5e20),8,cursor);put(h,S(88840),S(59228),8,cursor);
 U count=get(h,S(88848),S(a5410),4);h->r->descriptor_count=count;x[26]=S(a5418);if(count)descriptors(h,count,&cursor);
 cursor=up32m(cursor);put(h,S(889dc),S(a5e20),8,cursor);x[19]=S(a53f8);flags=release_flag(h,S(889ec),x[19],32);if(flags&32)halt(h,4,S(89b88),S(89b88),0);
 pair(h,S(889f4),h->sp+0x20,x[1],x[0]);U next=get(h,S(889f8),S(a5e20),8)+UINT64_C(0x2000000);
 put(h,S(88a08),S(a5408),8,next);put(h,S(88a10),S(594d8),8,next);put(h,S(88a18),S(a7e38),4,0);put(h,S(88a20),S(594c8),4,0);
 x[20]=x[23];x[23]=S(59000);put(h,S(88a2c),S(59204),4,0);phys=get(h,S(88a30),x[20]+0xb40,8);x[25]=S(59000);put(h,S(88a40),S(59200),4,(x[21]-phys)>>14);put(h,S(88a48),S(5920c),4,0);
 x[0]=va_pa(h,S(20000),S(88a58));phys=get(h,S(88a58),x[20]+0xb40,8);put(h,S(88a68),S(59208),4,(x[0]-phys)>>14);put(h,S(88a70),S(59214),4,0);
 h->r->cursor=cursor;h->r->value=x[0];h->r->stop=S(88a78);
}
int vm_sptm_boot_layout_entry_state_at_reference(const mapper_bus*b,U base,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_entry_result*r,sptm_boot_layout_entry_state*state){
 (void)ret;if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H storage={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.sp=sp,.profile=profile};H*h=&storage;if(input){memcpy(h->x,input,sizeof(h->x));memcpy(r->parameters,input,sizeof(r->parameters));}
 if(!setjmp(h->fault)){if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);if(entry!=S(88770))halt(h,4,entry,entry,0);prefix(h);}
 if(state&&!r->status){state->sp=h->sp;state->sp_known=1;memcpy(state->x,h->x,sizeof(h->x));state->known_mask=UINT64_C(0x3ff80003);state->nzcv=h->nzcv;state->nzcv_known=1;}
 return(int)r->status;
}
int vm_sptm_boot_layout_entry_at_reference(const mapper_bus*b,U base,U entry,const U input[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_entry_result*r){
 return vm_sptm_boot_layout_entry_state_at_reference(b,base,entry,input,sp,ret,profile,invoke,opaque,r,0);
}
