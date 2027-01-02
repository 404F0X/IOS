/* Source-shaped binding of the 21G93 AppleH16ANEInterface resource factory.
 * External IOSurface, VM and IOVM lifecycles are real strict invoke boundaries.
 * No allocation address, mapping result or target-final byte is an input here. */
#include "driver_shared_resource.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define B UINT64_C(0xfffffe0000000000)
typedef struct {
    const mapper_bus *bus; driver_shared_resource_result *out;
    driver_shared_resource_pauth_fn pac;driver_shared_resource_invoke_fn invoke;
    void *opaque;U x[31],sp,caller_return; jmp_buf escape;
} Host;
static void halt(Host*h,unsigned status,U pc,U address,U width)
{h->out->status=status;h->out->stop=B+pc;h->out->missing=address;h->out->width=width;longjmp(h->escape,1);}
static U get(Host*h,U pc,U address,unsigned n)
{
    U v=0;if(!h->bus->read||!h->bus->read(h->bus->opaque,B+pc,address,n,&v))halt(h,1,pc,address,n);
    h->out->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;
}
static void put(Host*h,U pc,U address,unsigned n,U value)
{
    if(n<8)value&=(UINT64_C(1)<<(n*8))-1;
    if(!h->bus->write||!h->bus->write(h->bus->opaque,B+pc,address,n,value))halt(h,2,pc,address,n);
    h->out->writes++;
}
static U pac(Host*h,U pc,U word,U pointer,U modifier)
{
    U result=0;if(!h->pac||!h->pac(h->opaque,B+pc,word,pointer,modifier,&result))halt(h,3,pc,pointer,8);
    h->out->authentications++;return result;
}
static U blend(U p,U type){return(p&UINT64_C(0x0000ffffffffffff))|(type<<48);}
static U invoke(Host*h,U pc,U target,const U args[8],unsigned mask)
{
    driver_shared_resource_call*c=&h->out->pending;memset(c,0,sizeof(*c));
    c->sp=h->sp;c->function.pc=B+pc;c->function.target=target;
    c->function.return_pc=B+pc+4;c->function.defined_argument_mask=mask;
    memcpy(c->function.arguments,args,8*sizeof(U));h->out->calls++;
    service_table_callee_result r={.stop=target,.missing=target,.status=4};
    if(!h->invoke||!h->invoke(h->opaque,c,&r)||r.status||!r.returned){
        h->out->status=r.status?r.status:4;h->out->stop=r.stop?r.stop:target;
        h->out->missing=r.missing;h->out->width=r.width;longjmp(h->escape,1);
    }
    memset(c,0,sizeof(*c));h->x[0]=r.value;return r.value;
}
static U direct(Host*h,U pc,U target,const U*a,unsigned mask)
{return invoke(h,pc,B+target,a,mask);}
static U virt(Host*h,U object,U load_pc,U auth_pc,U slot_pc,U slot,
              U call_pc,U discriminator,const U*a,unsigned mask)
{
    U v=get(h,load_pc,object,8);
    v=pac(h,auth_pc,UINT64_C(0xdac11a30),v,blend(object,0xcda1));
    U token=get(h,slot_pc,v+slot,8);
    U target=pac(h,call_pc,UINT64_C(0xd73f0911),token,blend(v+slot,discriminator));
    return invoke(h,call_pc,target,a,mask);
}
static void trace(Host*h,U pc,U code,U a1,U a2,U a3,U a4)
{U a[8]={code,a1,a2,a3,a4,0};(void)direct(h,pc,0x84197d8,a,63);}
static void log4(Host*h,U pc,U text)
{
    U a[8]={B+0x72f7490,get(h,pc-16,B+0x7c26e48,8),0,B+text};
    (void)direct(h,pc,0x85cbe00,a,15);
}
/* Exact forward 7FC0A50 length0x48: its two32-byte loads overlap; retain
 * both load/store groups instead of replacing them with a host memcpy. */
static void copy72(Host*h,U dest,U source)
{
    if(dest-source<72){U a[8]={dest,source,72};(void)direct(h,0x8ea78e8,0x7fc0b2c,a,7);return;}
    U a[4],b[4],tail[4],cursor=(dest+32)&~UINT64_C(31),delta=cursor-dest;
    for(unsigned i=0;i<4;i++)a[i]=get(h,0x7fc0a7c+(i/2)*4,source+i*8,8);
    source+=delta;
    for(unsigned i=0;i<4;i++)b[i]=get(h,0x7fc0a8c+(i/2)*4,source+i*8,8);
    source+=32;
    for(unsigned i=0;i<4;i++)put(h,0x7fc0a9c+(i/2)*4,dest+i*8,8,a[i]);
    U previous=72-delta,remaining=previous-64;
    if(previous>64)for(;;){
        for(unsigned i=0;i<4;i++)put(h,0x7fc0aac+(i/2)*4,cursor+i*8,8,b[i]);
        cursor+=32;
        for(unsigned i=0;i<4;i++)b[i]=get(h,0x7fc0ab8+(i/2)*4,source+i*8,8);
        source+=32;previous=remaining;remaining-=32;if(previous<=32)break;
    }
    source+=remaining;
    for(unsigned i=0;i<4;i++)tail[i]=get(h,0x7fc0ad0+(i/2)*4,source+i*8,8);
    for(unsigned i=0;i<4;i++)put(h,0x7fc0ad8+(i/2)*4,cursor+i*8,8,b[i]);
    cursor+=remaining;
    for(unsigned i=0;i<4;i++)put(h,0x7fc0ae4+(i/2)*4,cursor+32+i*8,8,tail[i]);
}
static U wrapper(Host*h)
{
    U saved_sp=h->sp;h->sp-=0x20;
    U a[8]={B+0xacba178};
    U o=virt(h,a[0],0x8ea7a78,0x8ea7a84,0x8ea7a88,0x68,0x8ea7a98,0x1601,a,1);
    if(o){
        U b[8]={o};U ok=virt(h,o,0x8ea7aa4,0x8ea7ab0,0x8ea7ab4,0x68,0x8ea7ac8,0x4a6a,b,1);
        if(!(ok&1)){(void)virt(h,o,0x8ea7ad0,0x8ea7adc,0x8ea7ae0,0x28,0x8ea7af4,0x3a87,b,1);o=0;}
    }
    h->sp=saved_sp;return o;
}
static void zero(Host*h,U pc,U address,unsigned bytes)
{for(unsigned i=0;i<bytes;i+=8)put(h,pc,address+i,8,0);}
static void complete(Host*h,U value)
{h->out->value=value;h->out->stop=h->caller_return;h->out->returned=1;}

static void factory(Host*h,U entry)
{
    U *x=h->x,s=h->sp,a[8]={0},r=0;
    if(entry==0x8ea7410){
        h->caller_return=x[30];s-=0x100;h->sp=s;
        x[29]=s+0xf0;
        x[22]=x[7];x[28]=x[6];put(h,0x8ea743c,s+0x4c,4,x[5]);
        x[27]=x[4];put(h,0x8ea7444,s+0x3c,4,x[3]);put(h,0x8ea7448,s+0x40,8,x[2]);
        x[23]=x[1];x[19]=x[0];x[21]=UINT32_C(0xe00002bd);
        x[20]=(uint32_t)x[4];x[24]=((uint32_t)x[4]>>16)&255;x[26]=((uint32_t)x[4]>>8)&255;
        put(h,0x8ea7474,s+0x90,8,0);zero(h,0x8ea747c,s+0x70,32);zero(h,0x8ea7488,s+0x50,32);
        trace(h,0x8ea74a4,0x061b002d,0,x[23],0,x[20]);
        x[0]=wrapper(h);goto post_wrapper;
    }
    if(entry==0x8ea74ac)goto post_wrapper;
    if(entry==0x8ea74dc)goto post_surface;
    if(entry==0x8ea7674)goto cleanup;
    if(entry==0x8ea77e8)goto mapping_ready;
    if(entry==0x8ea78a0)goto publish;
    if(entry==0x8ea7990)goto post_container;
    if(entry==0x8ea79e4)goto final_trace;
    halt(h,4,entry,B+entry,0);
post_wrapper:
    if(!x[0]){complete(h,x[21]);return;}
    x[25]=x[0];a[7]=get(h,0x8ea74b4,x[29]+0x19,1);a[3]=get(h,0x8ea74b8,x[29]+0x10,8);
    a[0]=x[19];a[1]=x[23]&UINT64_C(0xffffffff);a[2]=x[20];a[4]=x[28];a[5]=x[22];a[6]=0;
    x[0]=direct(h,0x8ea74d4,0x8ea4dbc,a,255);
    put(h,0x8ea74d8,s+0x58,8,x[0]);
post_surface:
    if(!x[0])goto cleanup;
    x[22]=x[0];x[21]=x[19]+0xe120;put(h,0x8ea74ec,s+0x50,8,x[23]);
    put(h,0x8ea74f4,s+0x88,4,x[20]);put(h,0x8ea74f4,s+0x8c,4,1);
    memset(a,0,sizeof(a));a[0]=x[0];(void)direct(h,0x8ea7500,0xa172428,a,7);
    a[0]=x[22];(void)direct(h,0x8ea7508,0xa174f60,a,1);
    /* a1739e4 is an actual3-word IOSurface descriptor getter. */
    x[0]=get(h,0xa1739e8,x[22]+0x30,8);put(h,0x8ea7514,s+0x68,8,x[0]);
    if(!x[0]){
        put(h,0x8ea7648,s,8,get(h,0x8ea763c,x[21],4));put(h,0x8ea7648,s+8,8,B+0x731d2b5);
        log4(h,0x8ea7668,0x72f8f91);x[21]=UINT32_C(0xe00002bd);goto cleanup;
    }
    x[28]=x[0];put(h,0x8ea7520,s+0x30,8,x[21]);x[22]=get(h,0x8ea7524,x[29]+0x18,1);
    if(!(x[22]&1)&&(get(h,0x8ea752c,x[19]+0xb4,1)&4)){
        U n=get(h,0x8ea7540,get(h,0x8ea753c,s+0x30,8),4);
        put(h,0x8ea7544,s+0x20,8,x[26]);put(h,0x8ea7544,s+0x28,8,x[27]&255);
        put(h,0x8ea7548,s+0x10,8,(uint32_t)x[27]>>24);put(h,0x8ea7548,s+0x18,8,x[24]);
        put(h,0x8ea7554,s,8,n);put(h,0x8ea7554,s+8,8,B+0x731d2b5);log4(h,0x8ea7574,0x72f8e87);
    }
    memset(a,0,sizeof(a));a[0]=x[28];(void)virt(h,x[28],0x8ea7578,0x8ea7584,0x8ea7588,0x20,0x8ea759c,0x2e4a,a,1);
    a[0]=x[28];a[1]=3;(void)virt(h,x[28],0x8ea75a0,0x8ea75ac,0x8ea75b0,0xd8,0x8ea75c8,0xf5b3,a,3);
    a[0]=x[19];a[1]=x[28];a[2]=s+0x80;a[3]=s+0x60;a[4]=get(h,0x8ea75d8,x[19]+0x358,8);a[5]=x[22];
    x[0]=direct(h,0x8ea75e8,0x8ea7b0c,a,63);x[21]=UINT32_C(0xe00002bd);
    if(!(uint32_t)x[0])goto mapping_ready;
    x[22]=x[0];r=get(h,0x8ea7600,get(h,0x8ea75fc,s+0x30,8),4);
    put(h,0x8ea760c,s+8,8,B+0x731d2b5);put(h,0x8ea760c,s+0x10,8,x[22]);put(h,0x8ea7610,s,8,r);
    log4(h,0x8ea7630,0x72f8f51);x[21]=x[22];
cleanup:
    x[22]=get(h,0x8ea7674,s+0x80,8);
    if(x[22]){
        memset(a,0,sizeof(a));a[0]=x[22];a[1]=1;(void)virt(h,x[22],0x8ea767c,0x8ea7688,0x8ea768c,0x90,0x8ea76a4,0x9c32,a,3);
        a[0]=get(h,0x8ea76a8,x[19]+0x368,8);a[1]=x[22];(void)virt(h,a[0],0x8ea76ac,0x8ea76b8,0x8ea76bc,0x90,0x8ea76d0,0x3cbb,a,3);
    }
    x[0]=get(h,0x8ea76d4,s+0x70,8);
    if(x[0]){memset(a,0,sizeof(a));a[0]=x[0];(void)virt(h,a[0],0x8ea76dc,0x8ea76e8,0x8ea76ec,0x28,0x8ea76fc,0x3a87,a,1);}
    x[19]=get(h,0x8ea7700,s+0x58,8);
    if(x[19]){
        x[22]=get(h,0x8ea7708,s+0x68,8);
        if(x[22]){
            memset(a,0,sizeof(a));a[0]=x[22];a[1]=2;(void)virt(h,x[22],0x8ea7710,0x8ea771c,0x8ea7720,0xe0,0x8ea7738,0x9285,a,3);
            a[0]=x[22];(void)virt(h,x[22],0x8ea773c,0x8ea7748,0x8ea774c,0x28,0x8ea7760,0x3a87,a,1);
        }
        memset(a,0,sizeof(a));a[0]=x[19];(void)direct(h,0x8ea7768,0xa175158,a,1);
        a[0]=x[19];a[1]=a[2]=0;(void)direct(h,0x8ea7778,0xa172980,a,7);
        a[0]=x[19];(void)virt(h,x[19],0x8ea777c,0x8ea7788,0x8ea778c,0x28,0x8ea77a0,0x3a87,a,1);
    }
    trace(h,0x8ea77c0,0x061b002e,0,0,0,x[20]);complete(h,x[21]);return;
mapping_ready:
    r=get(h,0x8ea77e8,x[19]+0xb4,1);x[22]=get(h,0x8ea77ec,s+0x30,8);x[24]=get(h,0x8ea77f0,s+0x4c,4);
    if(r&4){
        U d=get(h,0x8ea77f8,s+0x60,8),n=get(h,0x8ea77fc,x[22],4);
        put(h,0x8ea7804,s+0x10,8,d);put(h,0x8ea7804,s+0x18,8,x[24]);
        put(h,0x8ea7810,s,8,n);put(h,0x8ea7810,s+8,8,B+0x731d2b5);log4(h,0x8ea7830,0x72f8eb9);
    }
    if((uint32_t)x[24]){
        memset(a,0,sizeof(a));a[0]=get(h,0x8ea7838,s+0x68,8);a[1]=UINT32_C(0x10000000);
        x[0]=virt(h,a[0],0x8ea783c,0x8ea7848,0x8ea784c,0xe8,0x8ea7860,0x3ed6,a,3);
        put(h,0x8ea7864,s+0x70,8,x[0]);
        if(!x[0]){put(h,0x8ea7a38,s,8,get(h,0x8ea7a2c,x[22],4));put(h,0x8ea7a38,s+8,8,B+0x731d2b5);log4(h,0x8ea7a58,0x72f8f17);goto cleanup;}
        memset(a,0,sizeof(a));a[0]=x[0];x[0]=virt(h,a[0],0x8ea786c,0x8ea7878,0x8ea787c,0x78,0x8ea788c,0x34f6,a,1);
    }else{x[0]=0;put(h,0x8ea7898,s+0x70,8,0);}
    put(h,0x8ea789c,s+0x78,8,x[0]);
publish:
    x[20]=x[25]+0x10;x[8]=get(h,0x8ea78a4,x[20],8);
    x[16]=pac(h,0x8ea78b4,UINT64_C(0xdac11a30),x[8],blend(x[20],0x70f1));
    x[17]=pac(h,0x8ea78bc,UINT64_C(0xdac147f1),x[16],0);
    if(x[16]!=x[17])halt(h,4,0x8ea78c8,0xc472,0);
    x[21]=get(h,0x8ea78d4,s+0x40,8);
    if(s+0x50!=x[16]){
        copy72(h,x[16],s+0x50);x[8]=get(h,0x8ea78ec,x[20],8);x[9]=get(h,0x8ea78f0,s+0x3c,4);
        if(!x[8]){x[16]=0;goto store_record;}
    }else{x[9]=get(h,0x8ea7900,s+0x3c,4);}
    x[16]=pac(h,0x8ea7910,UINT64_C(0xdac11a30),x[8],blend(x[20],0x70f1));
    x[17]=pac(h,0x8ea7918,UINT64_C(0xdac147f1),x[16],0);
    if(x[16]!=x[17])halt(h,4,0x8ea7924,0xc472,0);
store_record:
    put(h,0x8ea7928,x[21],8,x[16]);h->out->record=x[16];h->out->record_bytes=0x48;
    memset(a,0,sizeof(a));a[0]=get(h,0x8ea793c,x[19]+((uint32_t)x[9]?0x478:0x470),8);a[1]=x[25];
    (void)virt(h,a[0],0x8ea7940,0x8ea794c,0x8ea7950,0xe8,0x8ea7964,0xc302,a,3);
    a[0]=x[25];(void)virt(h,x[25],0x8ea7968,0x8ea7974,0x8ea7978,0x28,0x8ea798c,0x3a87,a,1);
post_container:
    if(get(h,0x8ea7990,x[19]+0xb4,1)&4){
        memset(a,0,sizeof(a));a[0]=get(h,0x8ea7998,s+0x58,8);(void)direct(h,0x8ea799c,0xa173ae4,a,1);
        a[0]=get(h,0x8ea79a0,s+0x58,8);x[19]=get(h,0x8ea79a4,x[22],4);r=direct(h,0x8ea79a8,0xa173ae4,a,1);
        U d=get(h,0x8ea79ac,s+0x60,8);put(h,0x8ea79b0,s+0x18,8,x[23]);put(h,0x8ea79b0,s+0x20,8,d);
        put(h,0x8ea79bc,s+8,8,B+0x731d2b5);put(h,0x8ea79bc,s+0x10,8,r);put(h,0x8ea79c0,s,8,x[19]);log4(h,0x8ea79e0,0x72f8fd9);
    }
final_trace:
    r=get(h,0x8ea79e4,x[22]+0xb8,8);put(h,0x8ea79ec,x[22]+0xb8,8,r+x[23]);
    r=get(h,0x8ea79f0,x[21],8);x[0]=get(h,0x8ea79f4,r+8,8);x[19]=get(h,0x8ea79f4,r+0x10,8);x[20]=get(h,0x8ea79f8,r,8);
    memset(a,0,sizeof(a));a[0]=x[0];r=direct(h,0x8ea79fc,0xa173ae4,a,1);
    U p=get(h,0x8ea7a04,x[21],8),tag=get(h,0x8ea7a08,p+0x38,4);
    trace(h,0x8ea7a20,0x061b002e,x[19],x[20],(uint32_t)r,tag);complete(h,0);
}
int driver_shared_resource_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    driver_shared_resource_pauth_fn pac_fn,driver_shared_resource_invoke_fn invoke_fn,void*opaque,
    driver_shared_resource_result*out)
{
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    if(!bus||!x||entry<B){out->status=4;out->stop=entry;return 4;}
    Host state={.bus=bus,.out=out,.pac=pac_fn,.invoke=invoke_fn,.opaque=opaque,.sp=sp},*h=&state;
    memcpy(h->x,x,sizeof(h->x));h->caller_return=x[30];
    if(entry!=B+0x8ea7410&&entry!=B+0x8ea7a60){
        /* Interior caller-return comes from original prologue's saved slot. */
        /* It is read only when returning, via complete's caller ABI input. */
        h->caller_return=x[30];
    }
    if(setjmp(h->escape))return(int)out->status;
    if(entry==B+0x8ea7a60){U r=wrapper(h);complete(h,r);}
    else factory(h,entry-B);
    return(int)out->status;
}
