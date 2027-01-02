#include "mmu_runtime_channel_worker.h"
/* Reuse the actual current-query, mutex, IRQ and accounting code, not any
 * previous execution's state. Private names permit ordinary hook linking. */
#define runtime_environment_hook_reference channel_worker_hook_internal
#define environment_hook_timer_internal channel_worker_timer_internal
#define environment_hook_phase_internal channel_worker_phase_internal
#define environment_hook_accounting_start_internal channel_worker_account_start_internal
#define environment_hook_accounting_end_internal channel_worker_account_end_internal
#define get channel_worker_timer_get
#define put channel_worker_timer_put
#include "mmu_runtime_environment_hooks.c"
#undef get
#undef put
#undef runtime_environment_hook_reference
#undef environment_hook_timer_internal
#undef environment_hook_phase_internal
#undef environment_hook_accounting_start_internal
#undef environment_hook_accounting_end_internal

typedef struct {const mapper_bus*bus;service_table_invoke_fn invoke;void*opaque;unsigned profile;} CWInvoke;
static int cw_invoke(void*host,const service_table_call*c,service_table_callee_result*r)
{
    CWInvoke*s=host;
    if(c->target==0x1e190||c->target==0x1e1c8){
        environment_hook_result h;
        (void)channel_worker_hook_internal(s->bus,c->target,c->arguments[0],c->return_pc,r->daif,
            s->profile,cw_invoke,s,&h);
        *r=(service_table_callee_result){h.value,h.stop,h.missing,h.width,h.daif,h.status,h.returned};return 1;
    }
    return s->invoke?s->invoke(s->opaque,c,r):0;
}
static U cw_context(EnvironmentHook*s,U pool)
{
    U current=eh_current_query(s),lock=eh_read(s,0x380b4,pool+0x68,8);
    U status=eh_take(s,lock);
    if(status)eh_stop(s,4,0x3bb0c,status,0);
    U count=eh_read(s,0x380c4,pool+0x90,8),found=0,value=0;
    if(count<2)eh_stop(s,4,0x38208,0x291a4,0);
    U base=eh_read(s,0x380d0,pool+0x78,8),n=count-1,tail=n&3;
    if(count-2>=3){
        U left=n&~UINT64_C(3);
        for(;;){
            static const U reads[4]={0x38128,0x38134,0x38140,0x3814c};
            static const U continued[3]={0x38164,0x38178,0x3818c};
            static const U values[4]={0x3815c,0x38170,0x38184,0x38198};
            unsigned previous_match=0;
            for(unsigned j=0;j<4;j++){
                U pc=j&&previous_match?continued[j-1]:reads[j];
                U item=eh_read(s,pc,base+0x138+(U)j*0xf0,8);
                previous_match=item==current;
                if(previous_match){value=eh_read(s,values[j],base+0x150+(U)j*0xf0,8);found=1;}
            }
            base+=0x3c0;left-=4;if(!left)break;
        }
    }
    static const U reads[3]={0x380f4,0x381b4,0x381d0};
    static const U values[3]={0x381a4,0x381c0,0x381dc};
    for(U j=0;j<tail;j++){
        U item=eh_read(s,reads[j],base+0x138+j*0xf0,8);
        if(item==current){value=eh_read(s,values[j],base+0x150+j*0xf0,8);found=1;}
    }
    if(!found)eh_stop(s,4,0x38208,0x291a4,0);
    /*3BCF8 destructor performs the real current query/owner check. */
    current=eh_current_query(s);U owner=eh_read(s,0x9c338,lock,8)&~UINT64_C(3);
    if(owner==current){
        U recursion=eh_read(s,0x3bc84,lock+0x10,8);
        if(recursion){recursion=eh_read(s,0x3bc94,lock+0x10,8);eh_write(s,0x3bc94,lock+0x10,8,recursion-1);}
        else(void)eh_drop(s,lock);
    }
    return value;
}
int runtime_channel_worker_reference(const mapper_bus*bus,U entry,const U r[31],U sp,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_ipc_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));out->daif=daif;
    if(!r||!bus||profile!=1){out->status=4;out->stop=entry;return 4;}
    CWInvoke calls={bus,invoke,opaque,profile};
    if(entry==0x940b4){
        object_registry_result a;
        (void)runtime_object_registry_allocate(bus,entry,r[0],ret,daif,profile,&a);
        out->value=a.value;out->stop=a.stop;out->missing=a.missing;out->width=a.width;
        out->daif=a.daif;out->reads=a.reads;out->writes=a.writes;out->allocations=a.allocations;
        out->status=a.status;out->returned=a.returned;return(int)out->status;
    }
    if(entry==0x11840||entry==0x11ba4||entry==0x11d3c)
        return runtime_channel_objects_reference(bus,entry,r,sp,ret,daif,profile,cw_invoke,&calls,out);
    if(entry!=0x11f2c){out->status=4;out->stop=entry;out->missing=entry;return 4;}
    environment_hook_result h={.daif=daif};
    EnvironmentHook state={.bus=bus,.out=&h},*s=&state;
    if(!setjmp(s->escape)){
        (void)eh_read(s,0x11f58,0xd9cb0,8);
        U pool=eh_read(s,0x11f60,0x5087a0,8),context=cw_context(s,pool);
        out->value=context;
        if(!context)eh_stop(s,4,0x12134,0x291a4,0);
        U tag=eh_read(s,0x11f6c,context+0x84,4);
        if((uint32_t)tag==UINT32_MAX)eh_stop(s,4,0x12168,0x291a4,0);
        U manager=eh_read(s,0x11f98,0x5085d8,8);
        out->pending=(service_table_call){.pc=0x11f9c,.target=0x27d88,
            .arguments={manager,tag,0x12458,context,0,0},.defined_argument_mask=0x3f,.return_pc=0x11fa0};
        service_table_callee_result result={.daif=h.daif,.status=4,.stop=0x27d88,.missing=0x27d88};
        (void)cw_invoke(&calls,&out->pending,&result);h.daif=result.daif;
        if(result.status||!result.returned)eh_stop(s,result.status?result.status:4,result.stop,result.missing,result.width);
        eh_stop(s,4,0x11fa0,0x11fa0,0);
    }
    out->stop=h.stop;out->missing=h.missing;out->width=h.width;out->daif=h.daif;
    out->reads=h.reads;out->writes=h.writes;out->actions=h.actions;out->status=h.status;
    return(int)out->status;
}
