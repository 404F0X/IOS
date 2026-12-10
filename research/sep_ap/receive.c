#include <stdint.h>
typedef uint64_t U;
typedef int (*Read)(void *,U,U,unsigned,U *);
typedef int (*Write)(void *,U,U,unsigned,U);
typedef int (*Auth)(void *,U,unsigned,U,U,U *);
typedef int (*Call)(void *,U,U,unsigned,const U *,U *);
typedef int (*CompareExchangeByte)(void *,U,U,unsigned,unsigned,U *);
typedef struct {void *ctx;Read read;Write write;Auth auth;Call call;CompareExchangeByte cas8;} Environment;
typedef struct {U stop_pc,completed;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define R(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define W(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,target,n,...) do{U av[6]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(target),(n),av,&returned))return 0;}while(0)

static U blend(U address,unsigned diversity){return(address&UINT64_C(0xffffffffffff))|((U)diversity<<48);}
static int endpoint_call(Environment *e,U object,U sp,Result *r){
    U raw,table,target,returned=0;
    R(951811c,object,8,raw);r->stop_pc=K(9518128);
    if(!e->auth(e->ctx,r->stop_pc,0,raw,blend(object,0xcda1),&table))return 0;
    U slot=table+0x118;R(9518134,slot,8,raw);r->stop_pc=K(9518148);
    if(!e->auth(e->ctx,r->stop_pc,1,raw,blend(slot,0xd22f),&target))return 0;
    CALL(9518148,target,2,object,sp+0x28);
    r->stop_pc=K(95181d8);r->completed=1;return 1;
}

/* Separate ABI: original receive queue lock is held, x26 is saved interrupt
 * state, and sp+8 holds &manager->_no_ep_yet_messages. No lock is invented. */
int sep_ap_receive_push(Environment *e,U manager,U sp,U saved_irq,Result *r){
    U index,next,read_index,message,lock,returned=0;r->completed=0;
    R(9518188,manager+0xa60,4,index);next=((uint32_t)index+1)&31;
    R(9518194,manager+0xa64,4,read_index);
    if(next==(uint32_t)read_index){
        R(9518260,sp+8,8,lock);CALL(9518268,K(9535048),2,lock,saved_irq);
        return 2;
    }
    R(95181a8,sp+0x28,8,message);
    W(95181ac,manager+0xa68+((U)(uint32_t)index<<3),8,message);
    W(95181b0,manager+0xa60,4,next);
    R(95181b4,manager+0xa58,8,lock);
    CALL(95181b8,K(81568cc),1,lock);
    CALL(95181c0,K(815ab30),1,saved_irq);
    r->stop_pc=K(95181d8);r->completed=1;return 1;
}

/* Incoming message is the target's x8 after popMailbox and its saved copy is
 * already at sp+0x28. Every actual persistent load/store retains its target PC. */
int sep_ap_receive_dispatch(Environment *e,U manager,U sp,U incoming_message,U debug_pointer,Result *r){
    U debug,endpoint,opcode,latched,state,object,returned=0;r->completed=0;
    R(951803c,debug_pointer,4,debug);
    if(debug&UINT32_C(0xfffffff7)){
        CALL(9518064,K(84197d8),6,UINT64_C(0x82090020),(uint32_t)incoming_message,incoming_message>>32,0,0,0);
        R(9518068,sp+0x28,1,endpoint);
    }else endpoint=incoming_message&255;
    if(!endpoint){
        R(951807c,sp+0x2a,1,opcode);
        if(opcode==0x15||opcode==0xf){
            r->stop_pc=K(9518090);
            if(!e->cas8(e->ctx,r->stop_pc,manager+0x180,0,1,&latched))return 0;
            if(!latched){CALL(95180a8,K(8047c54),3,manager+0x180,0,0);goto done;}
            R(95180b0,sp+0x2a,1,opcode);
            if(opcode==0xf)goto done;
        }
    }
    R(95180bc,manager+0xcc,4,state);
    if((uint32_t)state==4){
        R(95180c8,manager+0xd8,8,object);
        CALL(95180d0,K(950ef84),2,object,sp+0x28);goto done;
    }
    R(95180d8,sp+0x28,1,endpoint);
    if(endpoint<=31){
        R(9501d64,K(ad79b00)+endpoint*8,8,object);
        if(object)return endpoint_call(e,object,sp,r);
    }else if(endpoint==0xfd){
        R(9518150,manager+0xe0,8,object);
        if(object)return endpoint_call(e,object,sp,r);
    }else if(endpoint==0xff){
        R(9518100,manager+0xd8,8,object);
        R(9518104,sp+0x2a,1,opcode);
        if(opcode==0xff)W(9518114,manager+0xcc,4,4);
        if(object)return endpoint_call(e,object,sp,r);
    }else{
        W(95181c8,sp,8,endpoint);CALL(95181d4,K(870376c),1,K(74a062a));goto done;
    }
    R(9518158,sp+0x28,1,endpoint);
    if(endpoint>=32){CALL(951825c,K(95350ac),0,0);return 2;}
    W(9518164,sp,8,endpoint);CALL(951816c,K(870376c),1,K(74a068a));
    R(9518170,manager+0xa58,8,object);CALL(9518178,K(815ab30),1,0);
    U saved_irq=returned;CALL(9518184,K(8156844),1,object);
    return sep_ap_receive_push(e,manager,sp,saved_irq,r);
done:
    r->stop_pc=K(95181d8);r->completed=1;return 1;
}
