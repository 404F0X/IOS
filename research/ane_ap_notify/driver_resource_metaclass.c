/* KC21G93 OSValueObject<H11ANESharedMemorySurfaceParms>::MetaClass.
 * Source algorithms: OSValueObject.h:329..391, OSMetaClass.cpp:574..638,
 * OSObject.cpp typed operator new. This TU reuses strict resource primitives;
 * typed allocator is a separate, actual iomalloc_type.c implementation. */
#include "driver_resource_map.c"
#include "driver_resource_metaclass.h"
#include "../typed_heap/iomalloc_type.h"

static int meta_typed_invoke(void*opaque,const service_table_call*c,service_table_callee_result*r)
{
    Host*h=opaque;driver_shared_resource_call full={.function=*c,.sp=h->sp};
    r->stop=c->target;r->missing=c->target;r->status=4;
    return h->invoke&&h->invoke(h->opaque,&full,r);
}
static U meta_typed(Host*h,U view,U flags,U return_pc)
{
    iomalloc_type_result r;
    (void)iomalloc_type_reference(h->bus,B+0x8027108,view,flags,B+return_pc,meta_typed_invoke,h,&r);
    h->out->reads+=r.reads;
    if(r.status||!r.returned){
        h->out->status=r.status?r.status:4;h->out->stop=r.stop;h->out->missing=r.missing;
        h->out->width=r.width;h->out->pending.function=r.pending;h->out->pending.sp=h->sp;
        longjmp(h->escape,1);
    }
    return r.value;
}
static U meta_base(Host*h,U object,U name,U parent,U size)
{
    U previous_sp=h->sp;h->sp-=0x50;
    U token=pac(h,0x857d8a4,UINT64_C(0xdac10a30),B+0x7a90b00,blend(object,0xcda1));
    put(h,0x857d8a8,object,8,token);
    put(h,0x857d8ac,object+0x20,4,size);put(h,0x857d8ac,object+0x24,4,0);
    put(h,0x857d8b8,object+0x10,8,parent);
    U flags=get(h,0x857d8bc,B+0x7ae47c8,4);
    U expansion=meta_typed(h,B+0x7ae47a0,(flags&0x10)?4:0x8004,0x857d8d4);
    put(h,0x857d8d4,object+8,8,expansion);put(h,0x857d8d8,object+0x18,8,name);
    U stalled=get(h,0x857d8e0,B+0xabf75b0,8),a[8]={0};
    if(!stalled){
        a[1]=get(h,0x857d9a0,B+0xab3dcc8,4);put(h,0x857d9a4,h->sp,8,name);
        a[0]=0;a[2]=B+0x709c7e2;(void)direct(h,0x857d9b4,0x858bb54,a,7);
    }else if(!get(h,0x857d8e8,stalled+8,4)){
        U capacity=get(h,0x857d8f0,stalled+0xc,4),count=get(h,0x857d8f0,stalled+0x10,4);
        if(count>=capacity){
            U old=get(h,0x857d900,stalled+0x18,8);
            int32_t cap=(int32_t)capacity,next=(int32_t)(capacity+10);
            a[0]=(B+0x7aef1e0)|1;a[1]=cap>-11?(U)(int64_t)next*8:UINT64_C(0x8000000000000000);
            a[2]=0x50004;a[3]=0;U fresh=direct(h,0x857d930,0x8026c54,a,15);
            stalled=get(h,0x857d934,B+0xabf75b0,8);put(h,0x857d938,stalled+0x18,8,fresh);
            if(!fresh){put(h,0x857d9d4,stalled+0x18,8,old);put(h,0x857d9e0,stalled+8,4,0xdc004004);h->sp=previous_sp;return object;}
            put(h,0x857d940,stalled+0xc,4,(uint32_t)next);
            a[0]=fresh;a[1]=old;a[2]=(U)(int64_t)cap*8;(void)direct(h,0x857d950,0x7fc0a50,a,7);
            a[0]=(B+0x7aef230)|1;a[1]=old;a[2]=cap>=0?(U)(int64_t)cap*8:UINT64_C(0x8000000000000000);
            (void)direct(h,0x857d96c,0x80271b4,a,7);
            U n=get(h,0x857d97c,B+0xaba38b8,8);put(h,0x857d97c,B+0xaba38b8,8,n+80);
            stalled=get(h,0x857d980,B+0xabf75b0,8);count=get(h,0x857d984,stalled+0x10,4);
        }
        U classes=get(h,0x857d988,stalled+0x18,8);
        put(h,0x857d990,stalled+0x10,4,(uint32_t)count+1);
        put(h,0x857d994,classes+(uint32_t)count*8,8,object);
    }
    h->sp=previous_sp;return object;
}
static void meta_derived_store(Host*h,U object)
{
    U token=pac(h,0x8f088bc,UINT64_C(0xdac10a30),B+0x7c27a90,blend(object,0xcda1));
    put(h,0x8f088c0,object,8,token);
}
static U meta_allocate(Host*h)
{
    U previous_sp=h->sp;h->sp-=0x20;
    /* 85C77B8 GetOSValueObjectKTV is the real four-word address getter. */
    U view=B+0x7ae50a0,size=0x18;
    U saved_sp=h->sp;h->sp-=0x20;
    U n=get(h,0x8581254,view+0x2c,4)&0xffffff,object;
    if(n<size){U a[8]={B+0x7a93b10,size,0x41004,0};object=direct(h,0x858127c,0x8026c54,a,15);}
    else object=meta_typed(h,view,4,0x858128c);
    U accounting=get(h,0x8581294,B+0xaba38c0,8);put(h,0x8581294,B+0xaba38c0,8,accounting+size);
    h->sp=saved_sp;
    /* The inherited OSObject constructor and the derived store both sign
     * at their real PCs. No pre-signed instance pointer is accepted. */
    U token=pac(h,0x858138c,UINT64_C(0xdac10a30),B+0x7ad4910,blend(object,0xcda1));
    put(h,0x8581390,object,8,token);put(h,0x8581398,object+8,4,1);
    token=pac(h,0x8f09098,UINT64_C(0xdac10a30),B+0x7c2a858,blend(object,0xcda1));
    put(h,0x8f0909c,object,8,token);put(h,0x8f090a0,object+0x10,8,0);
    U m=B+0xacba178;
    for(;;){U old=get(h,0x857ee38,m+0x24,4);put(h,0x857ee38,m+0x24,4,(uint32_t)old+1);
        if(old)break;
        m=get(h,0x857ee40,m+0x10,8);if(!m)break;}
    h->sp=previous_sp;return object;
}
int driver_resource_metaclass_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    driver_shared_resource_pauth_fn pac_fn,driver_shared_resource_invoke_fn invoke_fn,void*opaque,
    driver_resource_map_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    if(!bus||!x){out->core.status=4;out->core.stop=entry;return 4;}
    Host state={.bus=bus,.out=&out->core,.pac=pac_fn,.invoke=invoke_fn,.opaque=opaque,.sp=sp},*h=&state;
    memcpy(h->x,x,sizeof(h->x));h->caller_return=x[30];
    if(setjmp(h->escape))return(int)out->core.status;
    switch(entry-B){
    case 0x8f0887c:{h->sp-=0x10;U parent=get(h,0x8f0889c,B+0x7c26df0,8);
        U o=meta_base(h,B+0xacba178,B+0x731ccf4,parent,0x18);meta_derived_store(h,o);complete(h,o);break;}
    case 0x857d86c:complete(h,meta_base(h,x[0],x[1],x[2],x[3]));break;
    case 0x8f088a8:meta_derived_store(h,x[0]);complete(h,x[0]);break;
    case 0x8f09054:complete(h,meta_allocate(h));break;
    case 0x857e6b4:(void)get(h,0x857e6d0,B+0xaba1678,8);halt(h,4,0x857e6d4,B+0x857e6d4,0);break;
    default:halt(h,4,entry-B,entry,0);
    }
    return(int)out->core.status;
}
typedef struct {const mapper_bus*bus;driver_shared_resource_pauth_fn pac;
    driver_shared_resource_invoke_fn invoke;void*opaque;driver_resource_map_result*out;} MetaBridge;
static int meta_chain_pac(void*opaque,U pc,U word,U pointer,U modifier,U*result)
{MetaBridge*m=opaque;return m->pac&&m->pac(m->opaque,pc,word,pointer,modifier,result);}
static int meta_chain_invoke(void*opaque,const driver_shared_resource_call*c,service_table_callee_result*r)
{
    MetaBridge*m=opaque;
    if(c->function.target!=B+0x8f09054)return m->invoke&&m->invoke(m->opaque,c,r);
    U x[31]={0};memcpy(x,c->function.arguments,8*sizeof(U));x[30]=c->function.return_pc;
    driver_resource_map_result inner;
    (void)driver_resource_metaclass_reference(m->bus,c->function.target,x,c->sp,m->pac,m->invoke,m->opaque,&inner);
    m->out->core.reads+=inner.core.reads;m->out->core.writes+=inner.core.writes;
    m->out->core.authentications+=inner.core.authentications;m->out->core.calls+=inner.core.calls;
    r->value=inner.core.value;r->stop=inner.core.stop;r->missing=inner.core.missing;r->width=inner.core.width;
    r->status=inner.core.status;r->returned=inner.core.returned;return !r->status&&r->returned;
}
int driver_resource_metaclass_chain_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    driver_shared_resource_pauth_fn pac_fn,driver_shared_resource_invoke_fn invoke_fn,void*opaque,
    driver_resource_map_result*out)
{
    if(entry==B+0x8f0887c||entry==B+0x857d86c||entry==B+0x8f088a8||entry==B+0x8f09054||entry==B+0x857e6b4)
        return driver_resource_metaclass_reference(bus,entry,x,sp,pac_fn,invoke_fn,opaque,out);
    if(!out)return 4;
    memset(out,0,sizeof(*out));MetaBridge bridge={bus,pac_fn,invoke_fn,opaque,out};driver_resource_map_result r;
    (void)driver_resource_chain_reference(bus,entry,x,sp,meta_chain_pac,meta_chain_invoke,&bridge,&r);
    U reads=out->core.reads,writes=out->core.writes,pacs=out->core.authentications,calls=out->core.calls;
    *out=r;out->core.reads+=reads;out->core.writes+=writes;out->core.authentications+=pacs;out->core.calls+=calls;
    return(int)out->core.status;
}
