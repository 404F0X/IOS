#include "object_unlock.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;upl_object_unlock_result*r;unsigned profile;
    service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} State;
static void halt(State*s,unsigned status,U pc,U address,U width){
    s->r->status=status;s->r->stop=pc;s->r->missing=address;s->r->width=width;longjmp(s->escape,1);
}
static U get(State*s,U pc,U address,unsigned width){
    U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,address,width,&v))halt(s,1,pc,address,width);
    s->r->reads++;return width==8?v:v&((UINT64_C(1)<<(8*width))-1);
}
static void put(State*s,U pc,U address,unsigned width,U value){
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,address,width,value))halt(s,2,pc,address,width);
    s->r->writes++;
}
static U action(State*s,unsigned kind,U pc,U operand){
    U value=0;if(!s->b||!s->b->action||!s->b->action(s->b->opaque,kind,pc,operand,&value))halt(s,3,pc,operand,0);
    s->r->actions++;return value;
}
static U call(State*s,U pc,U target,const U args[8],U mask,U ret){
    service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
    memcpy(c->arguments,args,8*sizeof(U));service_table_callee_result r={.status=4,.stop=target,.missing=target};
    if(s->invoke)s->invoke(s->opaque,c,&r);
    if(r.status||!r.returned)halt(s,r.status?r.status:4,r.stop,r.missing,r.width);
    memset(c,0,sizeof(*c));return r.value;
}
static void run(State*s,U lock,U ret){
    uint32_t previous,next;unsigned once=0;
    s->r->lock=lock;
    for(;;){
        previous=(uint32_t)get(s,K(802e760),lock+8,4);
        if(previous&0x10000){
            uint32_t spinning=(uint32_t)get(s,K(802e76c),lock+8,4);
            while(spinning&0x10000){
                (void)action(s,UPL_UNLOCK_WFE,K(802e774),UINT64_C(0xd503205f));
                spinning=(uint32_t)get(s,K(802e778),lock+8,4);
            }continue;
        }
        s->r->previous=previous;
        if(previous&0xffff){next=previous-1;if(next&0xffff)goto exchange;}
        else{
            if(previous&0x40000)next=previous&~UINT32_C(0x40000);
            else if(previous&0x80000)next=previous&~UINT32_C(0x80000);
            else{U a[8]={K(704e74a)};(void)call(s,K(802e8a8),K(872d078),a,1,K(802e8ac));halt(s,4,K(802e8ac),K(802e8ac),0);}
            if(!once)put(s,K(802e7b0),lock+0xc,4,0);
            once=1;
        }
        if(previous&0x200000)next&=(previous&0x20000)?~UINT32_C(0x200000):~UINT32_C(0x300000);
        else next&=~UINT32_C(0x100000);
exchange:
        s->r->next=next;s->r->attempts++;
        if(s->profile!=UPL_UNLOCK_SERIAL_SINGLE_PE)halt(s,3,K(802e7e4),UINT64_C(0x88adfd0c),4);
        U observed=get(s,K(802e7e4),lock+8,4);
        if(observed!=previous)continue;
        put(s,K(802e7e4),lock+8,4,next);break;
    }
    if(!(previous&0xfffe)){
        if(previous&0x200000){U a[8]={lock+1,0,0};(void)call(s,K(802e80c),K(8047c54),a,7,K(802e810));}
        if((previous&0x100000)&&(!(previous&0x200000)||!(previous&0x20000))){
            U a[8]={lock+2,0,0};(void)call(s,K(802e838),K(8047c54),a,7,K(802e83c));
        }
    }
    if(previous&0x400000){
        U thread=action(s,MAPPER_MRS,K(802e840),UINT64_C(0xd538d080));s->r->thread=thread;
        uint32_t count=(uint32_t)get(s,K(802e844),thread+0x204,4),next_count=count-1;
        put(s,K(802e84c),thread+0x204,4,next_count);
        if(!count){U a[8]={thread};(void)call(s,K(802e854),K(8730158),a,1,K(802e858));}
        if(next_count==0&&(get(s,K(802e85c),thread+0x1e9,1)&4)){
            U a[8]={thread,lock};(void)call(s,K(802e888),K(802e104),a,3,K(802e88c));
        }
    }
    s->r->value=(previous&0xffff)?1:2;s->r->stop=ret;s->r->returned=1;
}
int upl_object_unlock_reference(const mapper_bus*bus,U lock,U ret,unsigned profile,
    service_table_invoke_fn invoke,void*opaque,upl_object_unlock_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));State s={.b=bus,.r=out,.profile=profile,.invoke=invoke,.opaque=opaque};
    if(!setjmp(s.escape))run(&s,lock,ret);
    return out->status;
}
typedef struct {const mapper_bus*bus;upl_abort_object_unlock_result*r;unsigned profile;
    service_table_invoke_fn invoke;void*opaque;} Bridge;
static int invoke_unlock(void*opaque,const service_table_call*call,service_table_callee_result*out){
    Bridge*b=opaque;
    if(call->target==K(802e72c)){
        upl_object_unlock_result*r=&b->r->unlock;
        upl_object_unlock_reference(b->bus,call->arguments[0],call->return_pc,b->profile,b->invoke,b->opaque,r);
        b->r->unlock_calls++;b->r->reads+=r->reads;b->r->writes+=r->writes;b->r->actions+=r->actions;
        *out=(service_table_callee_result){.value=r->value,.stop=r->stop,.missing=r->missing,.width=r->width,.status=r->status,.returned=r->returned};
        return !r->status&&r->returned;
    }
    if(b->invoke)return b->invoke(b->opaque,call,out);
    out->status=4;out->stop=call->target;out->missing=call->target;return 0;
}
int upl_abort_object_unlock_reference(const mapper_bus*bus,U entry,const U registers[31],U sp,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,upl_abort_object_unlock_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));Bridge b={bus,out,profile,invoke,opaque};
    int status=upl_abort_finish_reference(bus,entry,registers,sp,invoke_unlock,&b,&out->caller);
    out->reads+=out->caller.reads;out->writes+=out->caller.writes;return status;
}
