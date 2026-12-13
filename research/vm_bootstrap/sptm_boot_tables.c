/* Actual87DE4 reserve /8810C commit: structured allocation and page-table
 * algorithms with explicit image base, real private frames and PAuth. */
#include "sptm_boot_tables.h"
#include "sptm_boot_allocate.h"
#include "sptm_page_permissions.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;sptm_boot_tables_result*r;service_table_invoke_fn invoke;void*opaque;U base,x[31],sp,nzcv,known;unsigned profile,nzcv_known;jmp_buf fault;} H;
#define S(x) (h->base+UINT64_C(0x##x))
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void lp(H*h,U pc,U a,unsigned first,unsigned second){U x=rd(h,pc,a,8),y=rd(h,pc,a+8,8);h->x[first]=x;h->x[second]=y;}
static void cmp(H*h,U a,U b,unsigned width){U mask=width==32?UINT64_C(0xffffffff):UINT64_MAX;a&=mask;b&=mask;U r=(a-b)&mask;unsigned s=width-1;h->nzcv=((r>>s)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>s)&1);h->nzcv_known=1;}
static void unsupported(H*h,U pc){stop(h,4,pc,pc,0);}
static U auth(H*h,unsigned kind,U pc,U word,U value,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))stop(h,3,pc,word,0);return out;}
static void barrier(H*h,U pc,U word){U out=0;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,11,pc,word,&out))stop(h,3,pc,word,0);}
static void pending(H*h,U pc,U target,unsigned mask){service_table_call*p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};for(unsigned i=0;i<8;i++)p->arguments[i]=h->x[i];h->x[30]=pc+4;unsupported(h,target);}
static void prologue(H*h,U pc,U bytes){if(h->profile==8)h->x[30]=auth(h,17,pc,UINT64_C(0xd503237f),h->x[30],h->sp);h->sp-=bytes;for(unsigned i=0;i<6;i++){unsigned a=i==5?29:28-i*2;pair(h,pc+8+4*i,h->sp+bytes-0x60+16*i,h->x[a],h->x[a==29?30:a-1]);}h->x[29]=h->sp+bytes-16;}
static void epilogue(H*h,U pc,U bytes,U ret){for(unsigned i=0;i<6;i++){unsigned a=i?18+2*i:29;lp(h,pc+4*i,h->sp+bytes-16-i*16,a,i?a-1:30);}h->sp+=bytes;U next=h->profile==8?auth(h,18,pc+28,UINT64_C(0xd65f0fff),h->x[30],h->sp):ret;if(next!=ret)unsupported(h,next);h->r->value=h->x[0];h->r->returned=1;h->r->stop=next;h->known=UINT64_C(0x7ff80001);}
/* Real helpers retain their own signed LR and caller callee-saved values. */
static U virtual_to_physical(H*h,U va,U ret){
 U caller=h->sp;h->x[0]=va;h->x[30]=ret;if(h->profile==8)h->x[30]=auth(h,17,S(87a74),UINT64_C(0xd503237f),ret,caller);
 h->sp-=0x30;pair(h,S(87a7c),h->sp+0x10,h->x[20],h->x[19]);pair(h,S(87a80),h->sp+0x20,h->x[29],h->x[30]);h->x[29]=h->sp+0x20;h->x[19]=va;
 U flags=rd(h,S(87a94),S(a53f8),8),pa=0;unsigned found=0;
 if(!(flags&0x100)){U virt=rd(h,S(87b3c),S(59220),8),phys=rd(h,S(87b44),S(5bb40),8);pa=va-virt+phys;found=1;}
 else{U n=rd(h,S(87aa0),S(a5a58),4);for(U i=0;i<n;i++){U row=S(a5a60)+24*i,lo=rd(h,S(87ac0),row+8,8);cmp(h,lo,va,64);if(lo<=va){U end=lo+(rd(h,S(87acc),row+16,4)<<14);cmp(h,end,va,64);if(end>va){pa=rd(h,S(87adc),row,8)+va-lo;found=1;break;}}cmp(h,n-i,1,64);}}
 if(!found){h->x[0]=rd(h,S(87af0),S(5bb30),8);pending(h,S(87af4),S(8c08c),1);}
 h->x[0]=pa;lp(h,S(87b28),h->sp+0x20,29,30);lp(h,S(87b2c),h->sp+0x10,20,19);h->sp=caller;
 if(h->profile==8){U next=auth(h,18,S(87b34),UINT64_C(0xd65f0fff),h->x[30],caller);if(next!=ret)unsupported(h,next);}return pa;
}
static U metadata(H*h,U pa,U ret){
 U caller=h->sp;h->x[0]=pa;h->x[30]=ret;if(h->profile==8)h->x[30]=auth(h,17,S(8c08c),UINT64_C(0xd503237f),ret,caller);
 h->sp-=0x20;pair(h,S(8c094),h->sp+0x10,h->x[29],h->x[30]);h->x[29]=h->sp+0x10;
 U base=rd(h,S(8c0a4),S(5bb40),8),end=rd(h,S(8c0ac),S(5bb48),8);cmp(h,base,pa,64);if(base<=pa)cmp(h,end,pa,64);else h->nzcv=0;
 if(pa<base||pa>=end)unsupported(h,S(8c0bc));
 h->x[0]=rd(h,S(8c140),S(594e0),8)+(U)(uint32_t)((pa-base)>>14)*16;
 lp(h,S(8c148),h->sp+0x10,29,30);h->sp=caller;if(h->profile==8){U next=auth(h,18,S(8c150),UINT64_C(0xd65f0fff),h->x[30],caller);if(next!=ret)unsupported(h,next);}return h->x[0];
}
static void merge(H*h,const U x[31],U mask,U sp,U nzcv,unsigned nzcv_known){for(unsigned i=0;i<31;i++)if(mask&(UINT64_C(1)<<i))h->x[i]=x[i];h->known=mask;h->sp=sp;h->nzcv=nzcv;h->nzcv_known=nzcv_known;}
static U allocate(H*h,U pool){
 h->x[0]=9;h->x[1]=1;h->x[2]=pool;h->x[30]=S(87f34);sptm_boot_allocate_result r;sptm_boot_allocate_state s;
 vm_sptm_boot_allocate_state_at_reference(h->b,h->base,S(87334),h->x,h->sp,S(87f34),h->profile,h->invoke,h->opaque,&r,&s);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;merge(h,s.x,s.known_mask,s.sp,s.nzcv,s.nzcv_known);
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
static U linear(H*h,U pa,U base_pc,U virtual_pc){U base=rd(h,base_pc,S(5bb40),8),virt=rd(h,virtual_pc,S(59220),8);return pa-base+virt;}
/* The root and each child table use separate inline searches after the
 * region list has been published. Rows contain PA, VA, then a 16 KiB count. */
static U reserve_address(H *h, U physical, U flags, int root) {
    if (!(flags & 0x100))
        return linear(h, physical, root ? S(880e0) : S(88048), root ? S(880e8) : S(88050));
    U count = rd(h, root ? S(87e54) : S(87ffc), S(a5a58), 4);
    U body = root ? S(87e74) : S(8801c);
    for (U i = 0; i < count; ++i) {
        U row = S(a5a60) + i * 24;
        U start = rd(h, body, row, 8);
        cmp(h, physical, start, 64);
        if (physical >= start) {
            U end = start + (rd(h, body + 12, row + 16, 4) << 14);
            cmp(h, end, physical, 64);
            if (physical < end)
                return rd(h, body + 28, row + 8, 8) + (physical - start);
        }
        cmp(h, count - i, 1, 64);
    }
    pending(h, root ? S(87e9c) : S(87ed0), S(8d558), 1);
    return 0;
}
static void reserve(H*h,U ret){
 U*x=h->x;prologue(h,S(87de4),0xa0);x[24]=x[5];x[23]=x[4];wr(h,S(87e10),h->sp+0x38,4,x[1]);wr(h,S(87e10),h->sp+0x3c,4,x[2]);x[22]=x[0];
 if(!(uint32_t)x[1]){cmp(h,x[3],9,32);if((uint32_t)x[3]!=9)unsupported(h,S(880cc));}
 cmp(h,x[3],9,32);if((uint32_t)x[3]!=9){cmp(h,x[3],0x13,32);if((uint32_t)x[3]!=0x13)unsupported(h,S(880f8));}
 x[0]=rd(h,S(87e38),S(5bb30),8);h->r->root=x[0];x[25]=S(a53f8);U flags=rd(h,S(87e44),x[25],8);x[20]=S(a5000);wr(h,S(87e4c),h->sp+0x28,8,x[3]);
 x[0]=reserve_address(h,x[0],flags,1);cmp(h,x[24],0,32);U protection=(uint32_t)x[24]?UINT64_C(0x0800000000000003):3;wr(h,S(87eb4),h->sp+0x30,8,protection);
 x[28]=(uint32_t)x[23];x[21]=0x38;x[24]=S(fc80);x[27]=1;
 do{U geometry=x[24]+x[27]*x[21],shift=rd(h,S(87ee4),geometry+0x10,8),mask=rd(h,S(87ee4),geometry+0x18,8);x[23]=x[0]+(U)(uint32_t)((x[22]&mask)>>(shift&63))*8;x[19]=rd(h,S(87ef4),x[23],8);h->nzcv=(((~(uint32_t)x[19])&3)==0)?4:0;h->nzcv_known=1;
  if((x[19]&3)!=3){flags=rd(h,S(87f04),x[25],8);if(flags&0x800)unsupported(h,S(88080));x[26]=x[24];x[21]=x[20];cmp(h,x[27],1,64);U lower=rd(h,S(87f18),h->sp+0x38,4),upper=rd(h,S(87f18),h->sp+0x3c,4);cmp(h,x[27],2,64);U pool=x[27]==2?lower:x[27]==1?upper:0;U pa=allocate(h,pool);
   U base=rd(h,S(87f38),S(5bb40),8),offset=pa-base,meta=rd(h,S(87f48),S(594e0),8)+(U)(uint32_t)(offset>>14)*16;x[24]=(uint32_t)(offset>>14);wr(h,S(87f58),meta+4,1,x[27]+1);
   base=rd(h,S(87f5c),S(5bb40),8);x[20]=x[24]<<14;protection=rd(h,S(87f68),h->sp+0x30,8);x[19]=(base+x[20])|protection;wr(h,S(87f70),x[23],8,x[19]);h->r->pte=x[19];
   U slot_pa=virtual_to_physical(h,x[23],S(87f7c)),parent=metadata(h,slot_pa,S(87f80)),dense=rd(h,S(87f84),S(594e0),8),old=rd(h,S(87f90),parent+8,2);wr(h,S(87f90),parent+8,2,old+1);cmp(h,old,0x800,32);if(old>=0x800)unsupported(h,S(8809c));
   U child=dense+x[24]*16;old=rd(h,S(87fa4),child+6,2);wr(h,S(87fa4),child+6,2,old+1);cmp(h,old,0xfff5,32);if(old>=0xfff5)unsupported(h,S(880ac));flags=rd(h,S(87fb4),x[25],8);if(flags&0x100)unsupported(h,S(87fbc));x[20]=x[21];x[21]=0x38;x[24]=x[26];
  }
  x[0]=x[19]&UINT64_C(0xfffffffff000);flags=rd(h,S(87ff4),x[25],8);x[0]=reserve_address(h,x[0],flags,0);x[27]++;cmp(h,x[27],x[28],64);
 }while(x[27]!=x[28]);
 epilogue(h,S(88060),0xa0,ret);
}
static U leaf(H*h,U va){
 h->x[0]=va;h->x[30]=S(88178);sptm_page_permissions_result r;sptm_page_permissions_state s;
 vm_sptm_page_permissions_state_at_reference(h->b,h->base,S(87100),h->x,h->sp,S(88178),h->profile,h->invoke,h->opaque,&r,&s);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;merge(h,s.x,s.known_mask,s.sp,s.nzcv,s.nzcv_known);
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}return r.value;
}
static void commit(H*h,U ret){
 U*x=h->x;prologue(h,S(8810c),0x80);if(rd(h,S(88138),S(a53f8),8)&0x20000)unsupported(h,S(88280));
 U pages=(uint32_t)x[2];if(pages){x[20]=x[3];x[21]=x[1];x[19]=x[0];x[22]=(U)(uint32_t)x[4]<<2;x[24]=S(59000);x[25]=pages;x[26]=0x38;x[27]=0x603;x[28]=1;x[23]=S(5bb50);
 do{U slot=leaf(h,x[19]);h->r->leaf_slot=slot;if(!slot)unsupported(h,S(88230));U old=rd(h,S(8817c),slot,8);h->nzcv=(((~(uint32_t)old)&3)==0)?4:0;h->nzcv_known=1;if((old&3)==3)unsupported(h,S(88248));
  U attribute=x[20];cmp(h,x[20],16,32);if((uint32_t)x[20]==16){U base=rd(h,S(8819c),S(5bb40),8),meta=rd(h,S(881a8),S(594e0),8)+(U)(uint32_t)((x[21]-base)>>14)*16,kind=rd(h,S(881b0),meta+2,1);attribute=rd(h,S(881b8),S(5bb57)+kind*0x38,1);}
  U pte=(x[21]&UINT64_C(0xfffffffff000))|(((uint32_t)attribute<<4)&0xc0)|((attribute&3)<<53)|x[22]|x[27];wr(h,S(881dc),slot,8,pte);h->r->pte=pte;
  U slot_pa=virtual_to_physical(h,slot,S(881e4));U parent=metadata(h,slot_pa,S(881e8));h->r->value=parent;old=rd(h,S(881ec),parent+8,2);wr(h,S(881ec),parent+8,2,old+1);cmp(h,old,0x800,32);if(old>=0x800)unsupported(h,S(88260));x[21]+=0x4000;x[19]+=0x4000;x[25]--;cmp(h,x[25],0,64);
 }while(x[25]);}
 barrier(h,S(88208),UINT64_C(0xd5033bbf));barrier(h,S(8820c),UINT64_C(0xd5033fdf));epilogue(h,S(88210),0x80,ret);
}
static void execute_tables(H *h, U entry, U ret) {
    if (setjmp(h->fault)) return;
    if (h->profile != 7 && h->profile != 8) stop(h, 3, entry, UINT64_C(0xd503237f), 8);
    if (entry == S(87de4)) reserve(h, ret);
    else if (entry == S(8810c)) commit(h, ret);
    else unsupported(h, entry);
}
int vm_sptm_boot_tables_state_at_reference(const mapper_bus*b,U base,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_tables_result*r,sptm_boot_tables_state*state){
 if(!r)return 4;
 memset(r,0,sizeof(*r));if(state)memset(state,0,sizeof(*state));H h={.b=b,.r=r,.invoke=invoke,.opaque=opaque,.base=base,.sp=sp,.profile=profile,.known=UINT64_C(0x7ff80001)};if(registers)memcpy(h.x,registers,sizeof(h.x));
 execute_tables(&h,entry,ret);
 if(state){
    U exported = UINT64_C(0x7ff80001);
    if (r->pending.target == base + 0x877a8 && r->pending.pc == base + 0x87678)
        exported |= 2; /* X1 is the attribute argument of this nested BL. */
    memcpy(state->x,h.x,sizeof(h.x));
    state->known_mask=h.known & exported;
    state->sp=h.sp;state->sp_known=1;
    state->nzcv=h.nzcv;state->nzcv_known=h.nzcv_known;
 }
 return(int)r->status;
}
int vm_sptm_boot_tables_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_tables_result*r){return vm_sptm_boot_tables_state_at_reference(b,base,entry,x,sp,ret,profile,invoke,opaque,r,0);}
int vm_sptm_boot_tables_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_tables_result*r){return vm_sptm_boot_tables_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);}
