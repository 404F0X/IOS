/* Live88770 inventory publication, after the first actual boot allocation.
 * Child allocations/bzero execute the already recovered PC-aware functions. */
#include "sptm_boot_layout_inventory.h"
#include "sptm_bzero.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_layout_inventory_result*r;
 service_table_invoke_fn invoke;void*opaque;U base,x[31],known,sp,nzcv;
 unsigned profile,nzcv_known;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U r=(a-b)&mask;unsigned s=width-1;h->nzcv=((r>>s)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>s)&1);h->nzcv_known=1;}
static void pending(H*h,U pc,U target,U mask){service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)p->arguments[i]=h->x[i];h->x[30]=pc+4;halt(h,4,target,target,0);}
static U auth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
static U sparse_virtual(H*h,U pa){
 U flags=get(h,S(88d24),h->x[21],8);h->x[27]=S(a5000);
 if(!(flags&0x100)){U phys=get(h,S(89bc8),h->x[23]+0xb40,8),virt=get(h,S(89bd0),S(59220),8);return pa-phys+virt;}
 U count=get(h,S(88d2c),h->x[24]+0xa58,4);
 for(U i=0;i<count;i++){U row=S(a5a60)+i*24,lo=get(h,S(88d50),row,8);cmp(h,pa,lo,64);if(pa>=lo){U end=lo+(get(h,S(88d5c),row+16,4)<<14);cmp(h,end,pa,64);if(end>pa)return pa-lo+get(h,S(88d6c),row+8,8);}cmp(h,count-i,1,64);}
 h->x[0]=pa;pending(h,S(88d7c),S(8d558),1);return 0;
}
/* Actual8C08C physical-RAM metadata branch and invalid-pointer sentinel.
 * A nonempty out-of-RAM directory stops at its first unimplemented word. */
static U metadata(H*h,U pa,U ret){
 U caller=h->sp;h->x[0]=pa;h->x[30]=ret;if(h->profile==8)h->x[30]=auth(h,17,S(8c08c),UINT64_C(0xd503237f),ret,caller);
 h->sp-=0x20;put(h,S(8c094),h->sp+0x10,8,h->x[29]);put(h,S(8c094),h->sp+0x18,8,h->x[30]);h->x[29]=h->sp+0x10;
 U lo=get(h,S(8c0a4),S(5bb40),8),hi=get(h,S(8c0ac),S(5bb48),8),value;cmp(h,lo,pa,64);if(lo<=pa)cmp(h,hi,pa,64);else h->nzcv=0;
 if(lo<=pa&&hi>pa)value=get(h,S(8c140),S(594e0),8)+(U)(uint32_t)((pa-lo)>>14)*16;
 else{h->x[0]=0;if(!(pa>>46)&&get(h,S(8c0cc),S(594c8),4))halt(h,4,S(8c0d4),S(8c0d4),0);cmp(h,0,0,64);value=S(9c004);}
 h->x[0]=value;h->x[29]=get(h,S(8c148),h->sp+0x10,8);h->x[30]=get(h,S(8c148),h->sp+0x18,8);h->sp=caller;
 if(h->profile==8){U branch=auth(h,18,S(8c150),UINT64_C(0xd65f0fff),h->x[30],caller);if(branch!=ret)halt(h,4,branch,branch,0);}return value;
}
static U allocate(H*h,U pc,U kind,U pages,U pool){
 h->x[0]=kind;h->x[1]=pages;h->x[2]=pool;h->x[30]=pc+4;h->r->allocation_calls++;
 sptm_boot_allocate_result r;sptm_boot_allocate_state state;
 vm_sptm_boot_allocate_state_at_reference(h->b,h->base,S(87334),h->x,h->sp,pc+4,h->profile,h->invoke,h->opaque,&r,&state);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;memcpy(h->x,state.x,sizeof(h->x));h->known=state.known_mask;h->sp=state.sp;h->nzcv=state.nzcv;h->nzcv_known=state.nzcv_known;
 if(r.status){h->r->pending=r.pending;halt(h,r.status,r.stop,r.missing,r.width);}if(!r.returned||r.stop!=pc+4)halt(h,4,r.stop,r.stop,0);return h->x[0];
}
static void zero(H*h,U pc,U address,U bytes,U capacity){
 h->x[0]=address;h->x[1]=bytes;h->x[2]=capacity;h->x[30]=pc+4;sptm_bzero_result r;
 vm_sptm_bzero_at_reference(h->b,h->base,S(6dcbc),h->x,h->sp,pc+4,h->profile,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 /* The leaf has no private frame and preserves X19..29. Its volatile
  * temporaries/LR are intentionally left undefined by this output ABI. */
 h->known&=UINT64_C(0x3ff80001);h->x[0]=r.value;h->nzcv_known=0;
 if(r.status){h->r->pending=r.pending;halt(h,r.status,r.stop,r.missing,r.width);}if(!r.returned||r.stop!=pc+4)halt(h,4,r.stop,r.stop,0);
}
static void run(H*h){
 U*x=h->x;x[22]=x[0];x[0]=sparse_virtual(h,x[22]);put(h,S(88d84),S(594d0),8,x[0]);h->r->sparse=x[0];
 U flags=get(h,S(88d8c),x[21],8);put(h,S(88d8c),x[21],8,flags|0x40);if(flags&0x40)halt(h,4,S(89be4),S(89be4),0);
 U root=allocate(h,S(88da0),8,1,0);x[19]=S(5b000);put(h,S(88da8),x[19]+0xb30,8,root);h->r->root=root;
 U ptr=metadata(h,x[0],S(88db0));put(h,S(88db0),ptr+10,1,0);x[0]=get(h,S(88db4),x[19]+0xb30,8);ptr=metadata(h,x[0],S(88dbc));put(h,S(88dc0),ptr+9,1,2);
 U second=allocate(h,S(88dd0),2,1,0);put(h,S(88dd8),S(5bb38),8,second);h->r->second_root=second;
 U pool=allocate(h,S(88de8),2,10,2);put(h,S(88df0),S(59268),8,pool);h->r->pool2_begin=pool;put(h,S(88dfc),S(59270),8,pool+0x24000);h->r->pool2_end=pool+0x24000;
 x[23]=S(a7e40);put(h,S(88e0c),S(a5e30),8,x[23]);x[21]=0x1fe0;x[19]=UINT64_C(0xffffffff);
 do{U node=x[23];zero(h,S(88e24),node,32,x[21]);U next=node+32;put(h,S(88e2c),node+8,8,next);put(h,S(88e30),node,1,x[19]);x[21]-=32;x[23]=next;h->r->freelist_nodes++;cmp(h,x[21],32,64);}while(x[21]!=32);
 put(h,S(88e48),S(a9e08),8,0);x[24]=S(9c030);
 /* Ten separate checked calls have distinct caller PCs/capacities, while
  * sharing one record-clear algorithm. Their saved GPR updates are real. */
 static const U pc[10]={0x88e60,0x88e74,0x88e8c,0x88ea4,0x88ebc,0x88ed0,0x88ee0,0x88ef0,0x88f00,0x88f10};
 for(unsigned i=0;i<10;i++){
  if(i==1)x[19]=0x8040;else if(i==2)x[20]=0x7200;else if(i==3)x[21]=0x63c0;else if(i==4)x[23]=0x5580;
  zero(h,h->base+pc[i],x[24]+(U)i*0xe40,0xe40,0x8e80-(U)i*0xe40);h->r->cleared_records++;
 }
 h->r->value=x[0];h->r->stop=S(88f14);
}
int vm_sptm_boot_layout_inventory_state_at_reference(const mapper_bus*b,U base,U entry,const sptm_boot_allocate_state*input,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_layout_inventory_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(out)memset(out,0,sizeof(*out));H storage={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.profile=profile};H*h=&storage;
 if(input){memcpy(h->x,input->x,sizeof(h->x));h->known=input->known_mask;h->sp=input->sp;h->nzcv=input->nzcv;h->nzcv_known=input->nzcv_known;}
 if(!setjmp(h->fault)){if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);if(entry!=S(88d20)||!input||!input->sp_known||(input->known_mask&UINT64_C(0x3ff80001))!=UINT64_C(0x3ff80001))halt(h,4,entry,entry,0);run(h);}
 if(out){memcpy(out->x,h->x,sizeof(h->x));out->known_mask=h->known&UINT64_C(0x3ff80001);out->sp=h->sp;out->sp_known=1;out->nzcv=h->nzcv;out->nzcv_known=h->nzcv_known;}return(int)r->status;
}
