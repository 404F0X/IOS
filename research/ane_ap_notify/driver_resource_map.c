/* Reuse the factory's strict Bus/PAuth/callee primitives and original C,
 * not its saved RAM, PAC bank, allocations or previously observed results. */
#define driver_shared_resource_reference resource_factory_reference_internal
#include "driver_shared_resource.c"
#undef driver_shared_resource_reference
#include "driver_resource_map.h"

static void propagate(Host*h,const driver_resource_map_result*r)
{
    h->out->reads+=r->core.reads;h->out->writes+=r->core.writes;
    h->out->authentications+=r->core.authentications;h->out->calls+=r->core.calls;
    h->out->status=r->core.status;h->out->stop=r->core.stop;
    h->out->missing=r->core.missing;h->out->width=r->core.width;h->out->pending=r->core.pending;
    if(r->core.status||!r->core.returned)longjmp(h->escape,1);
}
int driver_resource_trace_reference(const mapper_bus*bus,const U x[31],U caller_return,
    driver_resource_map_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    if(!bus||!x){out->core.status=4;out->core.stop=B+0x84197d8;return 4;}
    Host state={.bus=bus,.out=&out->core},*h=&state;
    if(setjmp(h->escape))return(int)out->core.status;
    U thread=0;
    if(!bus->action||!bus->action(bus->opaque,MAPPER_MRS,B+0x84197dc,UINT64_C(0xd538d088),&thread))
        halt(h,3,0x84197dc,UINT64_C(0xd538d088),0);
    out->actions++;out->trace_thread=thread;
    if(thread)out->trace_id=get(h,0x84197e4,thread+0x498,8);
    out->trace_emit=get(h,0x841a53c,B+0xab34e2c,4);
    out->trace_enable=get(h,0x841a544,B+0xaba4430,4);
    if(out->trace_emit&&out->trace_enable)halt(h,4,0x841a554,B+0x841a554,0);
    out->core.value=x[0];out->core.stop=caller_return;out->core.returned=1;
    return 0;
}
typedef struct {
    const mapper_bus*bus;driver_shared_resource_pauth_fn pac;
    driver_shared_resource_invoke_fn invoke;void*opaque;
    driver_resource_map_result*out;
} Bridge;
static int bridge_pac(void*opaque,U pc,U word,U pointer,U modifier,U*result)
{
    Bridge*b=opaque;
    return b->pac&&b->pac(b->opaque,pc,word,pointer,modifier,result);
}
static int bridge_invoke(void*opaque,const driver_shared_resource_call*c,service_table_callee_result*r)
{
    Bridge*b=opaque;driver_resource_map_result inner;U x[31]={0};
    memcpy(x,c->function.arguments,8*sizeof(U));x[30]=c->function.return_pc;
    if(c->function.target==B+0x84197d8){
        (void)driver_resource_trace_reference(b->bus,x,x[30],&inner);
    }else if(c->function.target==B+0x8ea7b0c){
        (void)driver_resource_map_reference(b->bus,c->function.target,x,c->sp,b->pac,b->invoke,b->opaque,&inner);
    }else return b->invoke&&b->invoke(b->opaque,c,r);
    b->out->actions+=inner.actions;b->out->command=inner.command;b->out->device_address=inner.device_address;
    b->out->trace_thread=inner.trace_thread;b->out->trace_id=inner.trace_id;
    b->out->trace_emit=inner.trace_emit;b->out->trace_enable=inner.trace_enable;
    b->out->core.reads+=inner.core.reads;b->out->core.writes+=inner.core.writes;
    b->out->core.authentications+=inner.core.authentications;b->out->core.calls+=inner.core.calls;
    r->value=inner.core.value;r->stop=inner.core.stop;r->missing=inner.core.missing;
    r->width=inner.core.width;r->status=inner.core.status;r->returned=inner.core.returned;
    /* The outer factory's invoke copies result into its own pending boundary;
     * callers use the exact inner stop/missing rather than supplying success. */
    return !r->status&&r->returned;
}
static void map_trace(Host*h,driver_resource_map_result*out,U pc,U code)
{
    U x[31]={0};x[0]=code;
    driver_resource_map_result r;
    (void)driver_resource_trace_reference(h->bus,x,B+pc+4,&r);
    out->actions+=r.actions;out->trace_thread=r.trace_thread;out->trace_id=r.trace_id;
    out->trace_emit=r.trace_emit;out->trace_enable=r.trace_enable;
    propagate(h,&r);
}
static U sign_function(Host*h,U pc,U pointer)
{return pac(h,pc,UINT64_C(0xdac10230),pointer,0xb692);}
static void map_run(Host*h,U entry,driver_resource_map_result*out)
{
    U*x=h->x,s=h->sp,a[8]={0},guard=0,r=0;
    if(entry==0x8ea7b0c){
        s-=0xd0;h->sp=s;x[29]=s+0xc0;
        x[25]=x[5];x[22]=x[4];x[21]=x[3];x[27]=x[2];x[23]=x[1];x[19]=x[0];
        guard=get(h,0x8ea7b50,get(h,0x8ea7b4c,B+0x7c26e40,8),8);
        put(h,0x8ea7b54,x[29]-0x58,8,guard);x[26]=x[19]+0xe118;
        put(h,0x8ea7b68,s+0x28,8,0);put(h,0x8ea7b6c,s+0x24,4,0);
        zero(h,0x8ea7b70,s+0x58,16);zero(h,0x8ea7b78,s+0x30,32);
        map_trace(h,out,0x8ea7b94,0x061b005d);goto select_pool;
    }
    if(entry==0x8ea7b98)goto select_pool;
    if(entry==0x8ea7bdc)goto have_command;
    if(entry==0x8ea7cd8)goto prepare_command;
    if(entry==0x8ea7f38){x[23]=0;goto publish_mapping;}
    if(entry==0x8ea7f3c)goto publish_mapping;
    if(entry==0x8ea7fc8)goto canary;
    halt(h,4,entry,B+entry,0);
select_pool:
    r=get(h,0x8ea7b98,x[26],4);
    if((int32_t)r>=0xc0&&get(h,0x8ea7ba4,x[19]+0x360,8)==x[22]){
        a[0]=get(h,0x8ea7c58,x[19]+0x370,8);a[1]=0;
        x[0]=virt(h,a[0],0x8ea7c5c,0x8ea7c68,0x8ea7c6c,0x88,0x8ea7c80,0x239e,a,3);
        x[24]=x[0];if(!(x[25]&1))goto descriptor_flags;goto stock_ready;
    }
    a[0]=get(h,0x8ea7bb0,x[19]+0x368,8);a[1]=0;
    x[0]=virt(h,a[0],0x8ea7bb4,0x8ea7bc0,0x8ea7bc4,0x88,0x8ea7bd8,0x239e,a,3);
have_command:
    x[24]=x[0];x[22]=get(h,0x8ea7be0,x[19]+0x358,8);
    if(!(x[25]&1)){
descriptor_flags:
        r=get(h,0x8668600,x[23]+0x40,2);
        put(h,0x86685f4,x[23]+0x40,2,(uint32_t)r|1);
    }
stock_ready:
    x[20]=B+0x731e1a5;
    if(x[24])goto prepare_command;
    put(h,0x8ea7c0c,s,8,get(h,0x8ea7c08,x[26]+8,4));put(h,0x8ea7c0c,s+8,8,x[20]);
    log4(h,0x8ea7c2c,0x72fca7e);
    r=get(h,0x8ea7c30,x[26],4);
    if((int32_t)r>=0x70){a[0]=sign_function(h,0x8ea7c48,get(h,0x8ea7c40,B+0x7c26da8,8));a[1]=0x40;}
    else{a[0]=sign_function(h,0x8ea7c9c,get(h,0x8ea7c94,B+0x7c26da0,8));a[1]=0x20;}
    a[2]=a[3]=a[4]=a[7]=0;a[5]=1;a[6]=x[22];x[0]=direct(h,0x8ea7cc0,0x8656af0,a,255);x[24]=x[0];
    if(!x[0]){map_trace(h,out,0x8ea8020,0x061b005e);x[23]=UINT32_C(0xe00002bd);goto canary;}
    r=get(h,0x8ea7ccc,x[19]+0x378,4);put(h,0x8ea7cd4,x[19]+0x378,4,(uint32_t)r+1);
prepare_command:
    out->command=x[24];put(h,0x8ea7cd8,s+0x18,8,x[27]);
    a[0]=x[24];a[1]=x[23];a[2]=1;x[27]=1;
    (void)virt(h,x[24],0x8ea7cdc,0x8ea7ce8,0x8ea7cec,0x88,0x8ea7d0c,0x0b91,a,7);
    put(h,0x8ea7d10,s+0x28,8,0);put(h,0x8ea7d14,s+0x24,4,x[27]);
    r=get(h,0x8ea7d18,x[26],4);
    /* The vtable read/auth precedes address-width-dependent segment selection. */
    U vt=get(h,0x8ea7d1c,x[24],8);
    vt=pac(h,0x8ea7d28,UINT64_C(0xdac11a30),vt,blend(x[24],0xcda1));
    U token=get(h,0x8ea7d2c,vt+0xb8,8);
    x[28]=s+0x58;x[25]=s+0x30;
    a[0]=x[24];a[1]=s+0x28;a[2]=(int32_t)r>0x6f?x[25]:x[28];a[3]=s+0x24;
    U target=pac(h,0x8ea7d58,UINT64_C(0xd73f0931),token,blend(vt+0xb8,0x3968));
    r=invoke(h,0x8ea7d58,target,a,15);
    if(!(uint32_t)r){x[23]=0;goto publish_mapping;}
    U log_id=get(h,0x8ea7d60,x[26]+8,4);
    put(h,0x8ea7d64,s+8,8,x[20]);put(h,0x8ea7d64,s+0x10,8,r);
    put(h,0x8ea7d68,s,8,log_id);log4(h,0x8ea7d88,0x72fcac8);
    a[0]=x[24];a[1]=1;(void)virt(h,x[24],0x8ea7d8c,0x8ea7d98,0x8ea7d9c,0x90,0x8ea7db4,0x9c32,a,3);
    a[0]=B+0x731e1bd;r=direct(h,0x8ea7dc0,0x85c191c,a,1);a[1]=r;
    vt=get(h,0x8ea7dc8,x[22],8);vt=pac(h,0x8ea7dd4,UINT64_C(0xdac11a30),vt,blend(x[22],0xcda1));
    U stripped=pac(h,0x8ea7ddc,UINT64_C(0xdac147f1),vt,0);if(vt!=stripped)halt(h,4,0x8ea7de8,0xc472,0);
    token=get(h,0x8ea7df0,vt+0x3a8,8);a[0]=x[22];a[2]=a[3]=a[4]=a[5]=a[6]=0;
    target=pac(h,0x8ea7e14,UINT64_C(0xd73f0931),token,blend(vt+0x3a8,0x0988));
    (void)invoke(h,0x8ea7e14,target,a,127);
    a[0]=x[24];a[1]=x[23];a[2]=1;(void)virt(h,x[24],0x8ea7e18,0x8ea7e24,0x8ea7e28,0x88,0x8ea7e44,0x0b91,a,7);
    put(h,0x8ea7e48,s+0x28,8,0);put(h,0x8ea7e4c,s+0x24,4,x[27]);
    r=get(h,0x8ea7e50,x[26],4);vt=get(h,0x8ea7e54,x[24],8);
    vt=pac(h,0x8ea7e60,UINT64_C(0xdac11a30),vt,blend(x[24],0xcda1));token=get(h,0x8ea7e64,vt+0xb8,8);
    a[0]=x[24];a[1]=s+0x28;a[2]=(int32_t)r>0x6f?x[25]:x[28];a[3]=s+0x24;
    target=pac(h,0x8ea7e88,UINT64_C(0xd73f0931),token,blend(vt+0xb8,0x3968));
    x[23]=invoke(h,0x8ea7e88,target,a,15);if(!(uint32_t)x[23])goto publish_mapping;
    log_id=get(h,0x8ea7e94,x[26]+8,4);
    put(h,0x8ea7e98,s+8,8,x[20]);put(h,0x8ea7e98,s+0x10,8,x[23]);
    put(h,0x8ea7e9c,s,8,log_id);log4(h,0x8ea7ebc,0x72fcb21);
    a[0]=x[24];a[1]=1;(void)virt(h,x[24],0x8ea7ec0,0x8ea7ecc,0x8ea7ed0,0x90,0x8ea7ee8,0x9c32,a,3);
    r=get(h,0x8ea7eec,x[19]+0x358,8);
    a[0]=get(h,0x8ea7f00,x[19]+(x[22]==r?0x368:0x370),8);a[1]=x[24];
    (void)virt(h,a[0],0x8ea7f04,0x8ea7f10,0x8ea7f14,0x90,0x8ea7f28,0x3cbb,a,3);
    x[27]=0;x[24]=0;
publish_mapping:
    r=get(h,0x8ea7f3c,x[26],4);U lo=get(h,0x8ea7f40,s+0x58,4),wide=get(h,0x8ea7f44,s+0x30,8);
    U address=(int32_t)r>0x6f?wide:lo;
    put(h,0x8ea7f50,x[21],8,address);put(h,0x8ea7f58,get(h,0x8ea7f54,s+0x18,8),8,x[24]);
    out->device_address=address;out->command=x[24];
    if(get(h,0x8ea7f5c,x[19]+0xb4,1)&4){
        log_id=get(h,0x8ea7f64,x[26]+8,4);
        put(h,0x8ea7f68,s+8,8,x[20]);put(h,0x8ea7f68,s+0x10,8,address);
        put(h,0x8ea7f6c,s,8,log_id);log4(h,0x8ea7f8c,0x72fcb53);
    }
    if(!(x[27]&1)&&(get(h,0x8ea7f94,x[19]+0xb4,1)&4)){
        a[0]=x[19];a[1]=0;(void)direct(h,0x8ea7fa4,0x8eac564,a,3);
    }
    map_trace(h,out,0x8ea7fc4,0x061b005e);
canary:
    guard=get(h,0x8ea7fc8,x[29]-0x58,8);
    r=get(h,0x8ea7fd4,get(h,0x8ea7fd0,B+0x7c26e40,8),8);
    if(r!=guard){memset(a,0,sizeof(a));(void)direct(h,0x8ea8030,0x7fc826c,a,0);}
    complete(h,x[23]);
}
int driver_resource_map_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    driver_shared_resource_pauth_fn pac_fn,driver_shared_resource_invoke_fn invoke_fn,void*opaque,
    driver_resource_map_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    if(!bus||!x||entry<B){out->core.status=4;out->core.stop=entry;return 4;}
    Host state={.bus=bus,.out=&out->core,.pac=pac_fn,.invoke=invoke_fn,.opaque=opaque,.sp=sp},*h=&state;
    memcpy(h->x,x,sizeof(h->x));h->caller_return=x[30];
    if(setjmp(h->escape))return(int)out->core.status;
    map_run(h,entry-B,out);return(int)out->core.status;
}
int driver_resource_chain_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    driver_shared_resource_pauth_fn pac_fn,driver_shared_resource_invoke_fn invoke_fn,void*opaque,
    driver_resource_map_result*out)
{
    if(entry>=B+0x8ea7b0c&&entry<B+0x8ea8034)return driver_resource_map_reference(bus,entry,x,sp,pac_fn,invoke_fn,opaque,out);
    if(entry==B+0x84197d8)return driver_resource_trace_reference(bus,x,x[30],out);
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Bridge bridge={.bus=bus,.pac=pac_fn,.invoke=invoke_fn,.opaque=opaque,.out=out};
    driver_shared_resource_result factory_result;
    (void)resource_factory_reference_internal(bus,entry,x,sp,bridge_pac,bridge_invoke,&bridge,&factory_result);
    out->core.reads+=factory_result.reads;out->core.writes+=factory_result.writes;
    out->core.authentications+=factory_result.authentications;out->core.calls+=factory_result.calls;
    out->core.value=factory_result.value;out->core.stop=factory_result.stop;out->core.missing=factory_result.missing;
    out->core.width=factory_result.width;out->core.status=factory_result.status;out->core.returned=factory_result.returned;
    out->core.record=factory_result.record;out->core.record_bytes=factory_result.record_bytes;
    out->core.pending=factory_result.pending;
    return(int)out->core.status;
}
