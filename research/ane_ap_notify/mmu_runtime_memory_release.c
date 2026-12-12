#include "mmu_runtime_memory_release.h"
#define runtime_object_registry_reference channel_release_registry_internal
#define runtime_object_registry_allocate channel_release_allocate_internal
#define object_registry_retained_heap_internal channel_release_retained_heap_internal
#include "mmu_runtime_object_registry.c"
#undef object_registry_retained_heap_internal
#undef runtime_object_registry_reference
#undef runtime_object_registry_allocate

typedef struct {ObjectRegistry core;object_registry_result base;channel_ipc_result*out;} Release;
static U is_method(Release*s,U pointer)
{
    ObjectRegistry*t=&s->core;U heap=or_read(t,0x93988,0x50a408,8);
    if(!heap)return 0;
    U token=or_take(t,0x50a418),count=or_read(t,0x939a8,0x50a410,4),answer=0;
    static const U start_pc[4]={0x939b8,0x939ec,0x93a1c,0x93a4c};
    static const U size_pc[4]={0x939cc,0x939fc,0x93a2c,0x93a5c};
    if((int32_t)count>=1){
        for(U j=0;j<count&&j<4;j++){
            U start=or_read(t,start_pc[j],0x50a420+j*16,8);
            if(start<=pointer){U size=or_read(t,size_pc[j],0x50a428+j*16,8);
                if(pointer+1<=start+size){answer=1;break;}}
        }
        if(!answer&&count>4)or_stop(t,4,0x93a78,0x5512,0);
    }
    or_drop(t,0x50a418,token);return answer;
}
int runtime_memory_release_reference(const mapper_bus*bus,U pointer,U ret,U daif,
    unsigned profile,service_table_invoke_fn invoke,void*opaque,channel_ipc_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    volatile U address=pointer;
    Release*s=calloc(1,sizeof(*s));if(!s){out->status=4;out->stop=0x93b4c;return 4;}
    s->out=out;s->base.daif=daif;
    s->core=(ObjectRegistry){.bus=bus,.out=&s->base,.invoke=invoke,.opaque=opaque};
    s->core.heap=(Heap){.read=or_heap_read,.write=or_heap_write,.backed=or_backed,.out=&s->base.heap};
    ObjectRegistry*previous=object_registry_active;object_registry_active=&s->core;
    if(!setjmp(s->core.escape)){
        int error=setjmp(s->core.heap.escape);
        if(error)or_stop(&s->core,error==100?1:4,s->base.heap.stop,s->base.heap.missing,s->base.heap.missing_size);
        if(!bus||profile!=1)or_stop(&s->core,4,0x93b4c,profile,0);
        if(!is_method(s,address)){
            if(address){service_table_call*c=&out->pending;
                *c=(service_table_call){.pc=0x93bd4,.target=0x9f7ac,.arguments={address},.defined_argument_mask=1,.return_pc=ret};
                service_table_callee_result r={.status=4,.stop=0x9f7ac,.missing=0x9f7ac,.daif=daif};
                if(invoke)invoke(opaque,c,&r);
                s->base.daif=r.daif;
                if(r.status||!r.returned)or_stop(&s->core,r.status?r.status:4,r.stop,r.missing,r.width);
                out->value=r.value;memset(c,0,sizeof(*c));
            }
        }else{
            U valid=is_method(s,address);
            if(address&&valid){
                U header=or_read(&s->core,0x93b7c,address-8,8);
                if(header==UINT32_C(0xab5c155a))address=or_read(&s->core,0x93b90,address-16,8);
                U token=or_take(&s->core,0x50a418),heap=or_read(&s->core,0x93ba8,0x50a408,8);
                release_block(&s->core.heap,heap,address);
                or_drop(&s->core,0x50a418,token);
                if(!token)out->value=0; /*9B988 branches to A51D0 MOV W0,WZR. */
            }
        }
        out->stop=ret;out->returned=1;
    }
    object_registry_active=previous;
    out->reads=s->base.reads;out->writes=s->base.writes;out->actions=s->base.actions;out->daif=s->base.daif;
    if(s->base.status){out->status=s->base.status;out->stop=s->base.stop;out->missing=s->base.missing;out->width=s->base.width;}
    free(s);return(int)out->status;
}
