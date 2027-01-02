#include <stdint.h>
typedef uint64_t U;
typedef int(*Read)(void*,U,U,unsigned,U*);
typedef int(*Write)(void*,U,U,unsigned,U);
typedef int(*Auth)(void*,U,unsigned,U,U,U*);
typedef int(*Call)(void*,U,U,unsigned,const U*,U*);
typedef struct{void*ctx;Read read;Write write;Auth auth;Call call;} Environment;
typedef struct{U x0,stop_pc;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LOAD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define STORE(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
#define CALL(pc,t,n,...) do{U av[8]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(t),(n),av,&returned))return 0;}while(0)
static U blend(U a,unsigned d){return(a&UINT64_C(0xffffffffffff))|((U)d<<48);}
static int virtual_target(Environment*e,Result*r,U object,U slot,unsigned diversity,
    U loadpc,U authpc,U slotpc,U callpc,U*target)
{
    U raw,table;r->stop_pc=loadpc;if(!e->read(e->ctx,loadpc,object,8,&raw))return 0;
    r->stop_pc=authpc;if(!e->auth(e->ctx,authpc,0,raw,blend(object,0xcda1),&table))return 0;
    slot+=table;r->stop_pc=slotpc;if(!e->read(e->ctx,slotpc,slot,8,&raw))return 0;
    r->stop_pc=callpc;return e->auth(e->ctx,callpc,1,raw,blend(slot,diversity),target);
}
#define VT(obj,slot,div,lp,ap,sp,cp) do{if(!virtual_target(e,r,obj,0x##slot,0x##div,K(lp),K(ap),K(sp),K(cp),&target))return 0;}while(0)

/* Complete IOService control function, with exact external virtual boundaries. */
int asc_map_device(Environment*e,U provider,U index,U options,Result*r)
{
    U target,returned;
    VT(provider,3c8,6c99,8601298,86012a4,86012b0,86012c0);
    CALL(86012c0,target,2,provider,index);
    U descriptor=returned;if(!descriptor){r->x0=0;return 1;}
    VT(descriptor,e8,3ed6,86012c8,86012d4,86012d8,86012fc);
    CALL(86012fc,target,2,descriptor,options);r->x0=returned;return 1;
}

int asc_get_device(Environment*e,U provider,U index,U budget,Result*r)
{
    U key,target,returned;
    LOAD(8601324,K(aba23d0),8,key);
    VT(provider,108,82eb,8601328,8601334,8601340,8601350);
    CALL(8601350,target,2,provider,key);
    U array=returned;if(!array){r->x0=0;return 1;}
    VT(array,38,fffc,860135c,8601368,860136c,860137c);
    CALL(860137c,target,1,array);U meta=returned;
    for(;;){
        if(!budget--){r->stop_pc=K(8601388);return -2;}
        if(meta==K(aba1680))break;
        LOAD(8601390,meta+0x10,8,meta);
        if(!meta){r->x0=0;return 1;}
    }
    VT(array,118,8453,86013a8,86013b4,86013c0,86013e8);
    CALL(86013e8,target,2,array,index);r->x0=returned;return 1;
}

int asc_descriptor_map(Environment*e,U descriptor,U options,Result*r)
{
    U task,target,returned;
    LOAD(865e3b8,K(7ad2790),8,task);
    VT(descriptor,b0,b392,865e3c0,865e3cc,865e3d0,865e3e0);
    CALL(865e3e0,target,1,descriptor);
    CALL(865e40c,K(865d5c8),6,descriptor,task,0,(uint32_t)options|1,0,returned);
    r->x0=returned;return 1;
}

int asc_create_prefix(Environment*e,U descriptor,U task,U address,U options,U offset,U length,Result*r)
{
    U target,returned,zone,zone0,zone1;(void)task;(void)address;(void)options;(void)offset;
    if(!length){
        VT(descriptor,b0,b392,865d600,865d60c,865d610,865d624);
        CALL(865d624,target,1,descriptor);
    }
    LOAD(865d630,K(7a9ab20),8,zone);
    if(zone){
        LOAD(865d638,zone,8,zone0);LOAD(865d638,zone+8,8,zone1);
        CALL(865d640,K(8088eb0),3,zone0,zone1,4);r->stop_pc=K(865d644);return 2;
    }
    CALL(865d668,K(8026c54),4,K(7a93b10),0x58,0x41004,0);r->stop_pc=K(865d66c);return 2;
}

int asc_get_va(Environment*e,U map,Result*r)
{
    U value;LOAD(865dec0,map+0x28,8,value);r->x0=value;return 1;
}

/* Full withAddressRange factory. The meta object and allocation/initialization
 * services must actually exist; no cold BSS vptr or allocation result is used. */
int asc_physical_descriptor(Environment*e,U pa,U length,U options,U task,U incoming_sp,Result*r)
{
    U target,returned,sp=incoming_sp-0x40,meta=K(aba2bd0);
    STORE(86670ac,sp,8,pa);STORE(86670ac,sp+8,8,length);
    VT(meta,68,1601,86670b8,86670c4,86670c8,86670d8);
    CALL(86670d8,target,1,meta);U descriptor=returned;
    if(!descriptor){r->x0=0;return 1;}
    VT(descriptor,78,fe46,86670f8,8667104,8667108,8667130);
    U flags=(uint32_t)options|(task?0x10:0x20);
    CALL(8667130,target,7,descriptor,sp,1,0,task,flags,0);
    if(!((uint32_t)returned&1)){
        VT(descriptor,28,3a87,8667138,8667144,8667148,866715c);
        CALL(866715c,target,1,descriptor);descriptor=0;
    }
    r->x0=descriptor;return 1;
}

/* Explicit post-vm_map_reference initialization-tail ABI. These real stores
 * initialize fields; makeMapping is still required before an object may return
 * as a completed device mapping. */
int asc_init_fields(Environment*e,U map,U descriptor,U task,U options,U offset,U address,U length,Result*r)
{
    U target,returned;
    STORE(865d6ec,map+0xc,4,(uint32_t)options);
    STORE(865d6f0,map+0x30,8,length);STORE(865d6f0,map+0x38,8,task);
    STORE(865d6f4,map+0x20,8,offset);STORE(865d6f4,map+0x28,8,address);
    VT(descriptor,100,f358,865d6fc,865d708,865d710,865d734);
    CALL(865d734,target,7,descriptor,descriptor,task,map,(uint32_t)options|0x8000000,0,0);
    r->x0=returned;r->stop_pc=K(865d738);return 2;
}

int asc_consume_mapping(Environment*e,U transport,U map,Result*r)
{
    U target,returned;STORE(884cddc,transport+0x160,8,map);
    if(!map){CALL(884d4bc,K(8851efc),0,0);return -4;}
    VT(map,78,34f6,884cde4,884cdf0,884cdf4,884ce04);
    CALL(884ce04,target,1,map);U value=returned;
    STORE(884ce08,transport+0x100,8,value);
    if(!value){CALL(884d4c0,K(8851f48),0,0);return -4;}
    r->x0=value;r->stop_pc=K(884ce10);return 2;
}

int asc_publish_va_failure(Environment*e,U transport,U value,Result*r)
{
    U returned;STORE(884ce08,transport+0x100,8,value);
    if(!value){CALL(884d4c0,K(8851f48),0,0);return -4;}
    r->x0=value;r->stop_pc=K(884ce10);return 2;
}

int asc_device_key_producer(Environment*e,Result*r)
{
    U returned;CALL(861a57c,K(85c17b0),1,K(70a368d));
    STORE(861a584,K(aba23d0),8,returned);r->x0=returned;r->stop_pc=K(861a588);return 2;
}
