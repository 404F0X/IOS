/* The live88770 frame's workspace/metadata prefix.  Algorithms follow the
 * recovered boot_layout.c; accesses and nested ABI follow the bound words. */
#include "sptm_boot_layout_workspace.h"
#include "sptm_bzero.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_layout_workspace_result*r;
 service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;
 unsigned profile;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void lpair(H*h,U pc,U a,U*x,U*y){U first=get(h,pc,a,8),second=get(h,pc,a+8,8);*x=first;*y=second;}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;U r=(a-b)&mask;a&=mask;b&=mask;unsigned s=width-1;h->nzcv=((r>>s)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>s)&1);}
static U auth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
static void pending(H*h,U pc,U target,U mask){service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)p->arguments[i]=h->x[i];halt(h,4,target,target,0);}
static U va_pa(H*h,U va,U ret){
 U caller=h->sp;h->x[0]=va;h->x[30]=ret;if(h->profile==8)h->x[30]=auth(h,17,S(87a74),UINT64_C(0xd503237f),ret,caller);
 h->sp-=0x30;pair(h,S(87a7c),h->sp+0x10,h->x[20],h->x[19]);pair(h,S(87a80),h->sp+0x20,h->x[29],h->x[30]);h->x[29]=h->sp+0x20;h->x[19]=va;
 U flags=get(h,S(87a94),S(a53f8),8),physical=0;unsigned found=0;
 if(!(flags&0x100)){U virt=get(h,S(87b3c),S(59220),8),phys=get(h,S(87b44),S(5bb40),8);physical=va-virt+phys;found=1;}
 else{U count=get(h,S(87aa0),S(a5a58),4);for(U i=0;i<count;i++){U row=S(a5a60)+i*24,lo=get(h,S(87ac0),row+8,8);cmp(h,lo,va,64);if(lo<=va){U end=lo+(get(h,S(87acc),row+16,4)<<14);cmp(h,end,va,64);if(end>va){physical=get(h,S(87adc),row,8)+va-lo;found=1;break;}}cmp(h,count-i,1,64);}}
 if(!found){h->x[0]=get(h,S(87af0),S(5bb30),8);h->x[30]=S(87af8);pending(h,S(87af4),S(8c08c),1);}
 h->x[0]=physical;lpair(h,S(87b28),h->sp+0x20,&h->x[29],&h->x[30]);lpair(h,S(87b2c),h->sp+0x10,&h->x[20],&h->x[19]);h->sp=caller;
 if(h->profile==8){U target=auth(h,18,S(87b34),UINT64_C(0xd65f0fff),h->x[30],caller);if(target!=ret)halt(h,4,target,target,0);}return physical;
}
/* The two inline PA->VA lookups, including their own exact fallback BL. */
static U pa_va(H*h,U pa,unsigned second){
 U flags=get(h,second?S(88b4c):S(88a94),S(a53f8),8);if(second)pair(h,S(88b50),h->sp+0x30,h->x[14],h->x[13]);
 if(!(flags&0x100)){U phys=get(h,second?S(89bb0):S(89b94),S(5bb40),8),virt=get(h,second?S(89bb8):S(89b9c),S(59220),8);return pa-phys+virt;}
 U count=get(h,second?S(88b58):S(88aa0),S(a5a58),4);
 for(U i=0;i<count;i++){U row=S(a5a60)+i*24,lo=get(h,second?S(88b78):S(88ac0),row,8);cmp(h,lo,pa,64);if(lo<=pa){U end=lo+(get(h,second?S(88b84):S(88acc),row+16,4)<<14);cmp(h,end,pa,64);if(end>pa)return get(h,second?S(88b94):S(88adc),row+8,8)+pa-lo;}cmp(h,count-i,1,64);}
 h->x[0]=pa;h->x[30]=second?S(88ba4):S(88af4);pending(h,second?S(88ba0):S(88af0),S(8d558),1);return 0;
}
/* Actual8C08C metadata pointer helper; physical RAM branch is self-contained.
 * Out-of-RAM lookup retains its first real dependency, never a guessed row. */
static U metadata(H*h,U pa,U ret){
 U caller=h->sp;h->x[0]=pa;h->x[30]=ret;if(h->profile==8)h->x[30]=auth(h,17,S(8c08c),UINT64_C(0xd503237f),ret,caller);
 h->sp-=0x20;pair(h,S(8c094),h->sp+0x10,h->x[29],h->x[30]);h->x[29]=h->sp+0x10;
 U lo=get(h,S(8c0a4),S(5bb40),8),hi=get(h,S(8c0ac),S(5bb48),8);cmp(h,lo,pa,64);if(lo<=pa)cmp(h,hi,pa,64);else h->nzcv=0;
 U out;
 if(lo<=pa&&hi>pa){U index=(pa-lo)>>14;out=get(h,S(8c140),S(594e0),8)+(U)(uint32_t)index*16;}
 else{h->x[0]=0;if(pa>>46)goto invalid;U n=get(h,S(8c0cc),S(594c8),4);if(!n)goto invalid;halt(h,4,S(8c0d4),S(8c0d4),0);
 invalid:cmp(h,h->x[0],0,64);out=S(9c004);}
 h->x[0]=out;lpair(h,S(8c148),h->sp+0x10,&h->x[29],&h->x[30]);h->sp=caller;
 if(h->profile==8){U target=auth(h,18,S(8c150),UINT64_C(0xd65f0fff),h->x[30],caller);if(target!=ret)halt(h,4,target,target,0);}return out;
}
static void workspace(H*h){
 U*x=h->x;x[0]=get(h,S(88a78),S(59250),8);x[0]=va_pa(h,x[0],S(88a80));U phys=get(h,S(88a80),x[20]+0xb40,8);put(h,S(88a90),S(59210),4,(x[0]-phys)>>14);
 x[24]=S(a5000);x[0]=pa_va(h,x[21],0);x[27]=S(59000);put(h,S(88af8),S(594e0),8,x[0]);h->r->metadata_virtual=x[0];
 U pages=get(h,S(88afc),x[22]+0x3e0,4);x[20]=0x3fff+(pages<<4);U count=x[20]>>14;
 x[13]=get(h,S(88b0c),x[25]+0x200,4);phys=get(h,S(88b14),S(5bb40),8);x[0]=phys+(x[13]<<14);h->r->metadata_physical=x[0];put(h,S(88b20),S(59258),8,x[0]);x[14]=(uint32_t)(x[13]+count);put(h,S(88b34),S(59260),8,phys+((U)(uint32_t)(x[14]-1)<<14));
 U used=get(h,S(88b38),x[23]+0x204,4);put(h,S(88b40),x[23]+0x204,4,(uint32_t)(used+count));x[0]=pa_va(h,x[0],1);x[1]=x[20]&UINT64_C(0x1fffffc000);x[2]=UINT64_MAX;x[30]=S(88bb0);h->r->metadata_bytes=x[1];
 sptm_bzero_result z;vm_sptm_bzero_at_reference(h->b,h->base,S(6dcbc),x,h->sp,S(88bb0),h->profile,h->invoke,h->opaque,&z);h->r->reads+=z.reads;h->r->writes+=z.writes;h->r->actions+=z.actions;if(z.status){h->r->pending=z.pending;halt(h,z.status,z.stop,z.missing,z.width);}
 U descriptors=get(h,S(88bb4),S(a5410),4);
 if(descriptors){x[19]=0;x[20]=40;for(;;){U row=x[26]+x[19]*40;x[23]=row+32;U n=get(h,S(88bd8),x[23],4);
   if(n){x[21]=x[27];x[24]=0;x[25]=0;x[27]=row+16;x[28]=row+8;do{U pa=get(h,S(88bf8),x[27],8)+x[24];x[22]=get(h,S(88c00),x[28],1);U ptr=metadata(h,pa,S(88c08));put(h,S(88c08),ptr+2,1,x[22]);h->r->descriptor_pages++;x[25]++;n=get(h,S(88c10),x[23],4);x[24]+=0x4000;cmp(h,x[25],n,64);}while(x[25]<n);descriptors=get(h,S(88c24),S(a5410),4);x[24]=S(a5000);x[27]=x[21];}
   x[19]++;cmp(h,x[19],descriptors,64);if(x[19]>=descriptors)break;
 }}
 lpair(h,S(88c34),h->sp+0x30,&x[15],&x[14]);cmp(h,x[14],x[15],32);x[23]=S(5b000);
 if((uint32_t)x[14]<(uint32_t)x[15]){U ptr=get(h,S(88c44),x[27]+0x4e0,8),remaining=x[15]-x[14],bulk=remaining&~UINT64_C(3);cmp(h,remaining,3,64);
  if(remaining>3){for(U j=0;j<bulk;j+=4){U p=ptr+(x[14]+j)*16+2;put(h,S(88c68),p,1,2);put(h,S(88c6c),p+16,1,2);put(h,S(88c70),p+32,1,2);put(h,S(88c74),p+48,1,2);cmp(h,bulk-j,4,64);}cmp(h,remaining,bulk,64);x[14]+=bulk;}
  if(x[14]<x[15]){U left=x[14]-x[15];do{put(h,S(88ca0),ptr+x[14]*16+2,1,2);x[14]++;U old=left;left++;cmp(h,left,0,64);h->nzcv=((left>>63)<<3)|((left==0)<<2)|((old==UINT64_MAX)<<1);}while(left);}
  h->r->metadata_pages=remaining;
 }
 x[0]=get(h,S(88cb0),S(59250),8);x[0]=va_pa(h,x[0],S(88cb8));phys=get(h,S(88cb8),x[23]+0xb40,8);x[19]=(uint32_t)((x[0]-phys)>>14);x[20]=2+(x[19]<<4);x[22]=S(59000);x[21]=S(a53f8);
 for(;;){x[0]=get(h,S(88cd8),x[22]+0x218,8);x[0]=va_pa(h,x[0],S(88ce0));phys=get(h,S(88ce0),x[23]+0xb40,8);U end=(uint32_t)((x[0]-phys)>>14);cmp(h,x[19],end,64);if(x[19]>=end)break;U ptr=get(h,S(88cf4),x[27]+0x4e0,8);U kind=get(h,S(88cf8),ptr+x[20],1);cmp(h,kind,2,32);if(kind!=2)halt(h,4,S(89a90),S(89a90),0);x[19]++;x[20]+=16;h->r->workspace_pages++;}
 x[0]=2;x[1]=1;x[2]=0;h->r->value=x[0];h->r->stop=S(88d1c);
}
int vm_sptm_boot_layout_workspace_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_layout_entry_state*input,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_workspace_result*r,sptm_boot_layout_entry_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));H storage={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile};H*h=&storage;
 if(input){memcpy(h->x,input->x,sizeof(h->x));h->sp=input->sp;h->nzcv=input->nzcv;h->known=input->known_mask;}
 if(!setjmp(h->fault)){if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);if(entry!=S(88a78)||!input||!input->sp_known||(input->known_mask&UINT64_C(0x3ff80000))!=UINT64_C(0x3ff80000))halt(h,4,entry,entry,0);workspace(h);}
 if(out){memcpy(out->x,h->x,sizeof(h->x));out->known_mask=(h->known&UINT64_C(0x3ff80000))|(r->status?1:7);out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=1;}return(int)r->status;
}
