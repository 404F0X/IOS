/* PC-aware reconstruction of actual74DB0 gather and76524 publication.
 * Algorithm source: research/sptm_startup_memory/ctrr_range.c; real query
 * traversal is the linked SPTM72858/726A0 implementation, not a service.
 */
#include "sptm_boot_ctrr.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
typedef struct {const mapper_bus *b;sptm_boot_ctrr_result *r;unsigned profile;
    service_table_invoke_fn invoke;void *opaque;U base,nzcv;unsigned nzcv_known;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U missing,U width){h->r->status=status;h->r->stop=pc;h->r->missing=missing;h->r->width=width;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void load_pair(H*h,U pc,U a,U*x,U*y){U first=get(h,pc,a,8),second=get(h,pc,a+8,8);*x=first;*y=second;}
static U compare(U a,U b){U r=a-b;return ((r>>63)<<3)|((r==0)<<2)|((a>=b)<<1)|((((a^b)&(a^r))>>63)&1);}
static U pauth(H*h,unsigned kind,U pc,U word,U operand,U sp){U out=sp;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);return out;}
static void pending(H*h,U pc,U format){
    service_table_call *p=&h->r->pending;*p=(service_table_call){.pc=pc,.target=S(94a84),.return_pc=pc+4,.arguments={format},.defined_argument_mask=1};
    service_table_callee_result r={.status=4,.stop=S(94a84),.missing=S(94a84)};h->r->value=format;
    if(h->invoke)h->invoke(h->opaque,p,&r);
    halt(h,r.status?r.status:4,r.stop?r.stop:S(94a84),r.missing?r.missing:S(94a84),r.width);
}
static void action(H*h,unsigned kind,U pc,U word,U operand){U out=0;h->r->actions++;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,operand,&out))halt(h,3,pc,word,0);}
static U required(H*h,U x[31],U sp,U name,U ret){
    U child[31];memcpy(child,x,sizeof(child));child[0]=name;child[1]=1;child[30]=ret;
    sptm_debug_header_result r;h->r->queries++;
    vm_sptm_debug_header_at_reference(h->b,h->base,S(72858),child,sp,ret,h->profile,h->invoke,h->opaque,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status){h->r->pending=r.pending;h->r->value=r.value;halt(h,r.status,r.stop,r.missing,r.width);}
    return r.value;
}
/* Validation diagnostics retain the actual variadic escape on the callee
 * stack. All twelve globals have already been written at this point. */
static void invalid(H*h,U sp,const U a[12],unsigned group,unsigned field){
    static const unsigned names[]={0x7e43,0x7e4a,0x6fa8,0x6faf,0x6fb6,0x6fbd};
    static const unsigned begin[]={0x76760,0x76790,0x767c0,0x767f0,0x76820,0x76868};
    static const unsigned end[]={0x76770,0x767a0,0x767d0,0x76800,0x76830,0x76884};
    static const unsigned order[]={0x76780,0x767b0,0x767e0,0x76810,0x7684c,0x76894};
    U name=h->base+names[group];
    if(field==0){put(h,h->base+begin[group],sp+8,8,a[group*2]);put(h,S(7686c),sp,8,name);pending(h,S(76878),S(7057));}
    if(field==1){
        if(group==5)pair(h,S(76884),sp,name,a[group*2+1]);
        else {put(h,h->base+end[group],sp+8,8,a[group*2+1]);put(h,S(76834),sp,8,name);}
        pending(h,S(76840),S(706f));
    }
    pair(h,h->base+order[group],sp+8,a[group*2],a[group*2+1]);
    put(h,group==5?S(76898):S(76850),sp,8,name);pending(h,S(7685c),S(7085));
}
static void producer(H*h,U x[31],U caller_sp,U ret){
    U signed_lr=h->profile==8?pauth(h,17,S(76524),UINT64_C(0xd503237f),x[30],caller_sp):ret;
    U sp=caller_sp-0x60;h->r->producer_entered=1;h->r->value=x[0];
    pair(h,S(7652c),sp+0x20,x[24],x[23]);pair(h,S(76530),sp+0x30,x[22],x[21]);
    pair(h,S(76534),sp+0x40,x[20],x[19]);pair(h,S(76538),sp+0x50,x[29],signed_lr);
    if(!get(h,S(76544),S(58810),1)){
        U lo=get(h,S(76550),S(59238),8),hi=get(h,S(7655c),S(59248),8);
        if(lo<x[0]||x[1]+1<hi){pair(h,S(76744),sp+0x10,lo,hi);pair(h,S(76748),sp,x[0],x[1]);pending(h,S(76754),S(6f08));}
        if(!get(h,S(76570),S(a51b0),1)){
            lo=get(h,S(7657c),S(59230),8);hi=get(h,S(76588),S(59240),8);
            if(lo<x[2]||x[3]+1<hi){pair(h,S(768a0),sp+0x10,lo,hi);pair(h,S(768a4),sp,x[2],x[3]);pending(h,S(768b0),S(6f58));}
        }
        U *a=h->r->arguments;
        a[10]=get(h,S(76598),caller_sp+0x10,8);a[11]=get(h,S(76598),caller_sp+0x18,8);
        a[8]=get(h,S(7659c),caller_sp,8);a[9]=get(h,S(7659c),caller_sp+8,8);
        for(unsigned i=0;i<8;i++)a[i]=x[i];
        h->r->argument_mask=0xfff;
        static const unsigned writes[]={0x765a4,0x765ac,0x765b4,0x765bc,0x765c4,0x765cc,0x765d4,0x765dc,0x765e4,0x765ec,0x765f4,0x76600};
        for(unsigned i=0;i<12;i++){put(h,h->base+writes[i],S(58818)+i*8,8,a[i]);h->r->fields_written++;}
        for(unsigned i=0;i<6;i++){
            if(!a[i*2]||a[i*2]==UINT64_MAX)invalid(h,sp,a,i,0);
            if(!a[i*2+1]||a[i*2+1]==UINT64_MAX)invalid(h,sp,a,i,1);
            h->nzcv=compare(a[i*2],a[i*2+1]);h->nzcv_known=1;
            if(a[i*2]>a[i*2+1])invalid(h,sp,a,i,2);
        }
        static const unsigned words[]={0xd518b000,0xd518b028,0xd518b048,0xd518b068,0xd518b248,0xd518b268,0xd518b288,0xd518b2a8,0xd518b2c8,0xd518b2e8,0xd518b308,0xd518b328};
        for(unsigned i=0;i<12;i++){
            U pc=S(766c0)+i*8,value=i?get(h,pc-4,S(58818)+i*8,8):a[0];
            action(h,13,pc,words[i],value);
        }
        action(h,11,S(7671c),0xd5033fdf,0xd5033fdf);
        action(h,14,S(76720),0xd508871f,0xd508871f);
        action(h,11,S(76724),0xd503363f,0xd503363f);
        action(h,11,S(76728),0xd5033fdf,0xd5033fdf);
    }
    load_pair(h,S(7672c),sp+0x50,&x[29],&x[30]);load_pair(h,S(76730),sp+0x40,&x[20],&x[19]);
    load_pair(h,S(76734),sp+0x30,&x[22],&x[21]);load_pair(h,S(76738),sp+0x20,&x[24],&x[23]);
    U next=h->profile==8?pauth(h,18,S(76740),UINT64_C(0xd65f0fff),x[30],caller_sp):ret;
    if(next!=ret)halt(h,4,next,next,0);
    h->r->stop=next;h->r->returned=1;
}
static void gather(H*h,U x[31],U sp){
    static const unsigned names[]={0x69c0,0x6959,0x66fe,0x677f,0x6959,0x6959,0x69c0,0x69c0,0x6971,0x6978,0x698d,0x6997};
    static const unsigned ret[]={0x74dc4,0x74de0,0x74e00,0x74e18,0x74e34,0x74e44,0x74e5c,0x74e6c,0x74e88,0x74e9c,0x74eb8,0x74ecc};
    U *a=h->r->arguments;
    for(unsigned i=0;i<12;i++){
        if(i==1)x[25]=S(6959);
        if(!i)x[26]=S(69c0);
        U pc=h->base+ret[i],p=required(h,x,sp,h->base+names[i],pc);
        U lo=get(h,pc,p,8),n=(i&1)?get(h,pc,p+8,8):0;a[i]=(i&1)?lo+n-1:lo;h->r->argument_mask|=UINT64_C(1)<<i;
        if(i<4){static const unsigned stores[]={0x74dc8,0x74dec,0x74e04,0x74e24};put(h,h->base+stores[i],sp+0x50-(i*8),8,a[i]);}
        else if(i==4)x[24]=a[i];else if(i==5)x[25]=a[i];else if(i==6)x[27]=a[i];else if(i==7)x[26]=a[i];else if(i==8)x[19]=a[i];else if(i==9)x[22]=a[i];else if(i==10)x[23]=a[i];
    }
    pair(h,S(74ed8),sp+0x10,a[10],a[11]);pair(h,S(74edc),sp,a[8],a[9]);
    x[1]=get(h,S(74ee0),sp+0x48,8);x[0]=get(h,S(74ee0),sp+0x50,8);
    x[3]=get(h,S(74ee4),sp+0x38,8);x[2]=get(h,S(74ee4),sp+0x40,8);
    for(unsigned i=4;i<8;i++)x[i]=a[i];
    x[30]=S(74efc);producer(h,x,sp,S(74efc));h->r->returned=0;
}
int vm_sptm_boot_ctrr_state_at_reference(const mapper_bus*b,U base,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_ctrr_result*r,sptm_boot_ctrr_state*state){
    if(!r)return 4;
    if(state)memset(state,0,sizeof(*state));
    memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.base=base};H*h=&storage;
    U x[31]={0};if(registers)memcpy(x,registers,sizeof(x));r->value=x[0];
    if(!setjmp(h->escape)){
        if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
        if(entry==S(74db0))gather(h,x,sp);else if(entry==S(76524))producer(h,x,sp,ret);else halt(h,4,entry,entry,0);
    }
    if(state&&!r->status){memcpy(state->x,x,sizeof(x));state->known_mask=UINT64_C(0x3ff80001);state->sp=sp;state->sp_known=1;state->nzcv=h->nzcv;state->nzcv_known=h->nzcv_known;}
    return(int)r->status;
}
int vm_sptm_boot_ctrr_at_reference(const mapper_bus*b,U base,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_ctrr_result*r){
    return vm_sptm_boot_ctrr_state_at_reference(b,base,entry,registers,sp,ret,profile,invoke,opaque,r,0);
}
int vm_sptm_boot_ctrr_reference(const mapper_bus*b,U entry,const U registers[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_boot_ctrr_result*r){
    return vm_sptm_boot_ctrr_at_reference(b,UINT64_C(0xfffffff027000000),entry,registers,sp,ret,profile,invoke,opaque,r);
}
