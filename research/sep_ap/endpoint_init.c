#include <stdint.h>
typedef uint64_t U;
typedef int (*Read)(void *,U,U,unsigned,U *);
typedef int (*Write)(void *,U,U,unsigned,U);
typedef int (*Arch)(void *,U,unsigned,U,U,U *);
typedef struct {void *ctx;Read read;Write write;Arch arch;} Environment;
typedef struct {U stop_pc,call_pc,completed;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define R(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define W(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define A(pc,k,p,m,v) do{r->stop_pc=K(pc);if(!e->arch(e->ctx,K(pc),(k),(p),(m),&(v)))return 0;}while(0)
static U blend(U address,unsigned diversity){return(address&UINT64_C(0xffffffffffff))|((U)diversity<<48);}
static int service(Result *r,U target,U call_pc){r->stop_pc=target;r->call_pc=call_pc;return 0;}

/* kalloc_type_impl_external: dynamic zone/statistics/CPU fields remain live
 * inputs. No cold zero zone pointer or successful allocation is supplied. */
static int typed_fixed(Environment *e,U view,U flags,Result *r){
    U zone,stats,thread,cpu_ptr,cpu_id,counter,size;
    R(802711c,view,8,zone);
    if(!zone){
        R(802716c,view+0x2c,4,size);
        size&=UINT64_C(0xffffff);
        (void)size;(void)flags;
        return service(r,K(8026c54),K(802718c));
    }
    R(8027128,view+8,8,stats);
    A(802712c,2,0,0,thread);
    R(8027130,thread+0x1a0,8,cpu_ptr);
    R(8027134,cpu_ptr,2,cpu_id);
    U index=(uint32_t)(int32_t)(int16_t)cpu_id;
    R(8027140,stats+(index<<14)+0x1c,4,counter);
    if(!counter)R(8027154,view+0x30,8,zone);
    return service(r,K(8088eb0),K(8027160));
}

/* The target OSObject typed operator new preserves Z_ZERO in flags=4.
 * The full function's allocation/accounting tail requires an allocator result;
 * this interface stops at that actual resource call rather than inventing it. */
int sep_endpoint_typed_new(Environment *e,U view,U size,Result *r){
    U declared;
    r->completed=0;r->call_pc=0;
    R(8581254,view+0x2c,4,declared);
    declared&=UINT64_C(0xffffff);
    if(declared<size)return service(r,K(8026c54),K(858127c));
    return typed_fixed(e,view,4,r);
}

/* Readable persistent semantics of IOSlaveEndpoint::_init's real superclass
 * call, including IOEventSource::init and virtual setAction. Stack/PAC return
 * mechanics and all GPRs are checked by original A64 against the word map. */
int sep_endpoint_super_init(Environment *e,U object,U processor,U owner,U action,U refcon,U endpoint,Result *r){
    U base,raw,target,table,flags,old_action,reserved,allocation_flags;
    (void)owner;(void)action;(void)refcon;(void)endpoint;
    r->completed=0;r->call_pc=0;
    R(a144454,K(7e97b78),8,base);
    R(a144458,base+0x88,8,raw);
    A(a144468,1,raw,blend(base+0x88,0x178f),target);
    if(target!=K(8649140))return service(r,target,K(a144468));
    if(!processor){r->completed=1;return 1;}
    W(864915c,object+0x18,8,processor);
    R(8649160,object,8,raw);
    A(864916c,0,raw,blend(object,0xcda1),table);
    U slot=table+0xa0;
    R(8649170,slot,8,raw);
    A(8649184,1,raw,blend(slot,0x4994),target);
    if(target!=K(8649080))return service(r,target,K(8649184));
    R(8649098,object+0x2a,2,flags);
    if(flags&4){
        R(86490a0,object+0x20,8,old_action);
        if(old_action)return service(r,K(85d8c78),K(86490a8));
    }
    W(86490b0,object+0x20,8,0);
    W(86490b8,object+0x2a,2,flags&~UINT64_C(4));
    W(864918c,object+0x28,1,1);
    R(8649190,object+0x40,8,reserved);
    if(!reserved){
        R(86491a0,K(7ae6148),4,allocation_flags);
        allocation_flags=(allocation_flags&0x10)?4:0x8004;
        /* view=7ae6120, exactly the target's ExpansionData allocation. */
        return typed_fixed(e,K(7ae6120),allocation_flags,r);
    }
    return service(r,K(857da14),K(a14447c));
}
