/* Actual /arm-io compatible consumer and its bounded SPTM strncmp. */
#include "sptm_boot_arm_io.h"
#include "sptm_io_ranges.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define S(x) (UINT64_C(0xfffffff027000000)+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    sptm_boot_arm_io_result *r;
    unsigned profile;
    service_table_invoke_fn invoke;
    void *opaque;
    jmp_buf escape;
} H;
static void halt(H *h, unsigned status, U pc, U address, U width) {
    h->r->status=status; h->r->stop=pc; h->r->missing=address; h->r->width=width;
    longjmp(h->escape,1);
}
static U get(H *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,address,width,&value))
        halt(h,1,pc,address,width);
    h->r->reads++;
    return width<8?value&((UINT64_C(1)<<(width*8))-1):value;
}
static void put(H *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,address,width,value))
        halt(h,2,pc,address,width);
    h->r->writes++;
}
static void pending(H *h,U pc,U target,U format) {
    service_table_call *p=&h->r->pending;
    *p=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,
        .arguments={format},.defined_argument_mask=1};
    service_table_callee_result r={.status=4,.stop=target,.missing=target};
    h->r->value=format;
    if(h->invoke)h->invoke(h->opaque,p,&r);
    halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
}
static U lookup(H *h,const U caller[31],U sp,U wrapper) {
    U x[31];memcpy(x,caller,sizeof(x));
    x[0]=wrapper;x[1]=0;x[2]=S(7786);x[3]=sp+0x60;x[30]=S(74d5c);
    sptm_io_ranges_result r;h->r->lookup_calls++;
    vm_sptm_io_ranges_reference(h->bus,S(72440),x,sp,x[30],h->profile,0,0,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status) {
        h->r->pending=r.pending;
        /* The IO helper exposes unknown calls in Result instead of invoking
         * its callback. Forward that real dependency to our outer caller. */
        if(r.pending.target&&h->invoke) {
            service_table_callee_result unknown={.status=4,.stop=r.pending.target,.missing=r.pending.target};
            h->invoke(h->opaque,&r.pending,&unknown);
        }
        h->r->value=r.value;halt(h,r.status,r.stop,r.missing,r.width);
    }
    return r.value;
}
static U property(H *h,const U caller[31],U sp,U node,U wrapper) {
    U x[31];memcpy(x,caller,sizeof(x));
    x[0]=node;x[1]=S(9460);x[2]=caller[29]-0x58;x[3]=sp+0x5c;
    x[4]=get(h,S(74d6c),wrapper,8);x[5]=get(h,S(74d6c),wrapper+8,8);
    x[30]=S(74d84);
    sptm_debug_header_result r;h->r->property_calls++;
    vm_sptm_debug_header_reference(h->bus,S(726a0),x,sp,x[30],h->profile,h->invoke,h->opaque,&r);
    h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
    if(r.status) {
        h->r->pending=r.pending;h->r->value=r.value;
        halt(h,r.status,r.stop,r.missing,r.width);
    }
    return r.value;
}
static void vector(H *h,U pc,U address,unsigned char bytes[16]) {
    U first=get(h,pc,address,8),second=get(h,pc,address+8,8);
    for(unsigned i=0;i<8;i++){bytes[i]=(unsigned char)(first>>(i*8));bytes[i+8]=(unsigned char)(second>>(i*8));}
}
/* One real vector compare and the6BFFC mismatch/terminator resolution path.
 * Returns1 when this chunk resolves the function result, otherwise0. */
static int vector_compare(H *h,U read_pc,U *a,U *b,U remaining,U *result) {
    unsigned char left[16],right[16],index[16];
    vector(h,read_pc,*a,left);vector(h,read_pc+4,*b,right);*a+=16;*b+=16;
    unsigned interesting=0;
    for(unsigned i=0;i<16;i++)if(left[i]!=right[i]||!left[i])interesting=1;
    if(!interesting)return 0;
    vector(h,S(6c004),S(6bf00),index);
    unsigned ordinal=255;
    for(unsigned i=0;i<16;i++) {
        unsigned candidate=left[i]==right[i]&&left[i]?255:index[i];
        if(candidate<ordinal)ordinal=candidate;
    }
    if((U)ordinal>=remaining){*result=0;return 1;}
    U offset=(U)ordinal-16;
    U l=get(h,S(6c020),*a+offset,1),r=get(h,S(6c024),*b+offset,1);
    *result=l-r;return 1;
}
/* Actual6DCA4 tail branch to6BF10 strncmp. Scalar-prefix, alignment window,
 * vector and bounded mismatch paths follow the original access PCs. */
static U bounded_compare(H *h,U a,U b,U n) {
    U mask=(uint32_t)((uint32_t)get(h,S(6bf18),S(9c000),4)-16);
    U result=0;
    if(!n)return 0;
    while(a&15) {
        U l=get(h,S(6bf30),a++,1),r=get(h,S(6bf34),b++,1);
        result=l-r;if(result||!l)return result;
        if(!--n)return 0;
    }
    if(b&15) {
        U window=(0-b)&mask;
        for(;;) {
            if(window) {
                if(n<=window)break;
                U after=n-window;
                do {
                    if(vector_compare(h,S(6bf7c),&a,&b,n,&result))return result;
                    window-=16;
                } while(window);
                n=after;
            }
            do {
                U l=get(h,S(6bfa4),a++,1),r=get(h,S(6bfa8),b++,1);
                result=l-r;if(result||!l)return result;
                if(!--n)return 0;
            } while(a&15);
            window=mask;
        }
    }
    do {
        if(vector_compare(h,S(6bfd0),&a,&b,n,&result))return result;
        U before=n;n-=16;
        if(before<=16)return 0;
    } while(1);
}

int vm_sptm_boot_arm_io_reference(const mapper_bus *bus,U entry,
    const U registers[31],U sp,U return_pc,unsigned profile,
    service_table_invoke_fn invoke,void *opaque,sptm_boot_arm_io_result *r) {
    (void)return_pc;if(!r)return 4;memset(r,0,sizeof(*r));
    H h={.bus=bus,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
    U x[31]={0};if(registers)memcpy(x,registers,sizeof(x));r->value=x[0];
    if(!setjmp(h.escape)) {
        if(profile!=7)halt(&h,3,entry,profile,0);
        if(entry!=S(74d38))halt(&h,4,entry,entry,0);
        put(&h,S(74d38),x[29]-0x58,8,0);
        put(&h,S(74d3c),sp+0x5c,4,0);put(&h,S(74d40),sp+0x60,8,0);
        U wrapper=get(&h,S(74d44),x[20]+0x9a0,8);
        if((unsigned)lookup(&h,x,sp,wrapper)!=1)pending(&h,S(75138),S(94a44),S(6a47));
        wrapper=get(&h,S(74d64),x[20]+0x9a0,8);
        U node=get(&h,S(74d68),sp+0x60,8);r->node=node;
        if((unsigned)property(&h,x,sp,node,wrapper)!=1)pending(&h,S(75138),S(94a44),S(6a47));
        U compatible=get(&h,S(74d8c),x[29]-0x58,8),bytes=get(&h,S(74d90),sp+0x5c,4);
        r->compatible=compatible;r->compatible_bytes=bytes;
        U value=bounded_compare(&h,compatible,S(fb79),bytes);r->value=value;
        r->flag=(uint32_t)value==0;
        put(&h,S(74dac),S(58810),1,r->flag);
        r->stop=S(74db0);
    }
    return (int)r->status;
}
