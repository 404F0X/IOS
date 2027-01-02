#include <stdint.h>

typedef uint64_t U;
typedef int (*Read)(void*,U,U,unsigned,U*);
typedef int (*Write)(void*,U,U,unsigned,U);
typedef int (*Auth)(void*,U,unsigned,U,U,U*);
typedef int (*Call)(void*,U,U,unsigned,const U*,U*);
typedef struct {void *ctx;Read read;Write write;Auth auth;Call call;} Environment;
typedef struct {U x0,stop_pc,request,request_address,request_valid;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,target,n,...) do{U av[8]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(target),(n),av,&returned))return 0;}while(0)

static U blend(U address,unsigned diversity){return(address&UINT64_C(0xffffffffffff))|((U)diversity<<48);}
static int virtual_target(Environment*e,U object,U offset,unsigned diversity,
    U load_pc,U auth_pc,U slot_pc,U branch_pc,U *target,Result*r)
{
    U raw,table,slot;
    r->stop_pc=load_pc;if(!e->read(e->ctx,load_pc,object,8,&raw))return 0;
    r->stop_pc=auth_pc;if(!e->auth(e->ctx,auth_pc,0,raw,blend(object,0xcda1),&table))return 0;
    slot=table+offset;r->stop_pc=slot_pc;
    if(!e->read(e->ctx,slot_pc,slot,8,&raw))return 0;
    r->stop_pc=branch_pc;
    return e->auth(e->ctx,branch_pc,1,raw,blend(slot,diversity),target);
}

/* Target state control only. All callees and both pointer authentication
 * stages are explicit environment operations. No external result defaults to
 * success; a false callback stops before its operation has completed.
 */
int sep_ap_send(Environment*e,U manager,U endpoint_pointer,U message_pointer,U flags_pointer,
                U incoming_sp,U budget,Result*r)
{
    U provider,flags,message,endpoint,state,flag,selected,flow_flags;
    U scheduler,target,mask_pointer,debug_mask,returned=0,watchdog;
    U result=0,sp=incoming_sp-0x90;
    unsigned opcode,param;
    r->request_valid=0;
    LOAD(951a174,manager+0x88,8,provider);
    LOAD(951a178,flags_pointer,4,flags);
    LOAD(951a17c,message_pointer,8,message);
    LOAD(951a180,endpoint_pointer,4,endpoint);
    opcode=(unsigned)(message>>16)&255;param=(unsigned)(message>>24)&255;
    if(endpoint==0&&opcode==0x0c&&param==4)STORE(951a1a4,manager+0x12c,1,1);
    LOAD(951a1a8,manager+0xcc,4,state);
    if(state>9)goto nonreceptive;
    if((UINT32_C(0x6c)>>state)&1){
        if((endpoint&UINT32_C(0xfffffffe))!=0xfe)goto nonreceptive;
        flow_flags=flags;goto admitted;
    }
    if((UINT32_C(0x280)>>state)&1)goto active;
    if(state!=8)goto nonreceptive;
    if((flags&2)||endpoint||opcode!=0x12)goto wake;
    goto notready;

active:
    if(!budget--){r->stop_pc=K(951a1e8);return 3;}
    LOAD(951a1ec,K(ad7a528),1,flag);
    if(flag==1)goto assert_busy;
    LOAD(951a1f8,endpoint_pointer,4,endpoint);
    if(endpoint==0xff)goto assert_endpoint_ff;
    if(endpoint>=0x20&&endpoint!=0xfe)goto assert_endpoint_range;
    LOAD(951a214,flags_pointer,4,flow_flags);
admitted:
    /* Flag bit1 preserves the embedded endpoint byte. Otherwise the caller's
     * UInt32 endpoint is narrowed into the new request's low byte. */
    selected=message;
    if(flow_flags&2)goto pack;
    if(endpoint==0&&opcode==0x12){
        LOAD(951a22c,manager+0x12c,1,flag);
        if(flag)goto notready;
        LOAD(951a234,manager+0x120,8,scheduler);
        if(scheduler){
            if(!virtual_target(e,scheduler,0xb8,0x9a99,K(951a23c),K(951a248),K(951a24c),K(951a25c),&target,r))return 0;
            CALL(951a25c,target,1,scheduler);
        }
        selected=0;STORE(951a268,manager+0xcc,4,8);
        STORE(951a274,K(ad7a528),1,1);goto pack;
    }
    selected=endpoint;
    if(endpoint==0&&opcode==0x0c){
        LOAD(951a2d0,manager+0x120,8,scheduler);
        if(scheduler){
            if(!virtual_target(e,scheduler,0xb8,0x9a99,K(951a2d8),K(951a2e4),K(951a2e8),K(951a2f8),&target,r))return 0;
            CALL(951a2f8,target,1,scheduler);
        }
        LOAD(951a2fc,manager+0x12c,1,flag);
        if(!flag)goto assert_handshake;
        selected=0;STORE(951a30c,manager+0xcc,4,9);
    }
pack:
    LOAD(951a314,K(7cf7070),8,mask_pointer);
    LOAD(951a318,mask_pointer,4,debug_mask);
    U header=((uint32_t)message&UINT32_C(0xffffff00))|((uint32_t)selected&255);
    if(debug_mask&UINT32_C(0xfffffff7)){
        CALL(951a350,K(84197d8),6,UINT64_C(0x8209001c),header,message>>32,0,0,0);
    }
    U packet=(message&UINT64_C(0xffffffff00000000))|header;
    STORE(951a360,sp+0x20,8,packet);STORE(951a360,sp+0x28,8,0);
    r->request=packet;r->request_address=sp+0x20;r->request_valid=1;
    if(!virtual_target(e,provider,0x590,0x11c7,K(951a364),K(951a370),K(951a37c),K(951a39c),&target,r))return 0;
    CALL(951a39c,target,5,provider,0,sp+0x20,0,flags&1);
    result=returned;
    LOAD(951a3a4,manager+0x108,8,watchdog);
    if(watchdog){
        CALL(951a3b0,K(87033ec),1,0);
        if((uint32_t)returned){LOAD(951a3b8,manager+0x108,8,watchdog);CALL(951a3bc,K(94f8014),1,watchdog);}
    }
    if((uint32_t)result){
        CALL(951a3c8,K(951ae44),1,manager);
        LOAD(951a3cc,manager+0x198,1,flag);
        if(flag)goto fatal_post;
        STORE(951a3d4,sp,8,message_pointer);STORE(951a3d4,sp+8,8,result);
        CALL(951a3e0,K(85ed788),1,K(74a05af));goto finish;
    }
    LOAD(951a3e8,manager+0x120,8,scheduler);
    if(scheduler){
        U interval;LOAD(951a3f0,manager+0x128,4,interval);
        if(!virtual_target(e,scheduler,0xf8,0xcd74,K(951a3f4),K(951a400),K(951a404),K(951a414),&target,r))return 0;
        CALL(951a414,target,2,scheduler,interval);
    }
    result=0;goto finish;
nonreceptive:
    result=UINT64_C(0xe00002d8);LOAD(951a2ac,manager+0xcc,4,state);
    STORE(951a2b0,sp,8,state);CALL(951a3e0,K(85ed788),1,K(74a043f));goto finish;
notready:
    result=UINT64_C(0xe00002eb);goto finish;
wake:
    CALL(951a444,K(951a5d0),1,manager);
    if((uint32_t)returned)goto wake_error;
    STORE(951a450,K(ad7a528),1,0);
    CALL(951a458,K(951aa18),1,manager);goto active;
assert_busy:
    CALL(951a460,K(9535db4),0,0);
assert_endpoint_ff:
    CALL(951a464,K(9535e00),0,0);
assert_endpoint_range:
    CALL(951a468,K(9535e4c),0,0);
fatal_post:
    STORE(951a478,sp+0x10,8,K(749f6ec));STORE(951a478,sp+0x18,8,0x631);
    STORE(951a47c,sp,8,message_pointer);STORE(951a47c,sp+8,8,result);
    CALL(951a488,K(872d078),1,K(74a0583));
assert_handshake:
    CALL(951a48c,K(9535d68),0,0);
wake_error:
    CALL(951a498,K(951a75c),2,manager,0x1004);
    CALL(951a4ac,K(951a7d8),3,manager,0,K(74a048b));
    r->stop_pc=K(951a4b0);return 2;
finish:
    r->x0=result;r->stop_pc=K(951a43c);return 1;
}
