/* Target strncpy -> SIMD strnlen -> short memcpy/memset, build 21G93. */
#include "vfs_name_copy.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    vfs_name_copy_result *result;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h, unsigned status, U pc, U address, U width){
    h->result->status=status;
    h->result->stop=pc;
    h->result->missing=address;
    h->result->width=width;
    longjmp(h->escape,1);
}

static _Noreturn void boundary(Host *h, U pc){
    stop(h,4,pc,pc,0);
}

static U read_at(Host *h, U pc, U address, unsigned width){
    U value=0;
    const mapper_bus *b=h->bus;
    if(!b || !b->read || !b->read(b->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->result->reads++;
    return width==8 ? value : value&((UINT64_C(1)<<(width*8))-1);
}

static void write_at(Host *h, U pc, U address, unsigned width, U value){
    const mapper_bus *b=h->bus;
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!b || !b->write || !b->write(b->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->result->writes++;
}

static void read_vector(Host *h, U pc, U address, unsigned char bytes[16]){
    for(unsigned half=0;half<2;half++){
        U value=read_at(h,pc,address+half*8,8);
        for(unsigned index=0;index<8;index++)
            bytes[half*8+index]=(unsigned char)(value>>(index*8));
    }
}

/* The initial mask suppresses bytes before src in the aligned first load.
 * The index vector determines the first zero lane exactly as UMINV does. */
static U bounded_length(Host *h, U src, U limit){
    if(limit>>63)boundary(h,K(7fc68c0));
    if(!limit)return 0;
    U aligned=src&~UINT64_C(15), remaining=limit+(src&15);
    unsigned char bytes[16],indices[16],mask[16];
    read_vector(h,K(7fc683c),aligned,bytes);
    read_vector(h,K(7fc6844),K(7fc6800),indices);
    read_vector(h,K(7fc6850),K(7fc6810)-(src&15),mask);
    for(unsigned index=0;index<16;index++)bytes[index]|=mask[index];
    for(;;){
        unsigned first=255;
        for(unsigned index=0;index<16;index++){
            unsigned lane=bytes[index] ? 255 : indices[index];
            if(lane<first)first=lane;
        }
        if(first!=255){
            U count=remaining<first ? remaining : first;
            return aligned-src+count;
        }
        if(remaining<=16)return aligned-src+remaining;
        remaining-=16;
        aligned+=16;
        read_vector(h,K(7fc6860),aligned,bytes);
    }
}

static void copy_short(Host *h, U dst, U src, U count){
    if(dst-src<count)boundary(h,K(7fc0b2c));
    if(count>=64)boundary(h,K(7fc0a74));
    while(count>=8){
        U value=read_at(h,K(7fc0af8),src,8);
        write_at(h,K(7fc0afc),dst,8,value);
        src+=8;
        dst+=8;
        count-=8;
    }
    while(count){
        U value=read_at(h,K(7fc0b10),src,1);
        write_at(h,K(7fc0b14),dst,1,value);
        src++;
        dst++;
        count--;
    }
}

static void zero_short(Host *h, U dst, U count){
    if(count>=64)boundary(h,K(7fc0ca4));
    while(count>=8){
        write_at(h,K(7fc0cfc),dst,8,0);
        dst+=8;
        count-=8;
    }
    while(count){
        write_at(h,K(7fc0d10),dst,1,0);
        dst++;
        count--;
    }
}

int vfs_name_copy_reference(const mapper_bus *bus, U dst, U src, U len,
    U capacity, vfs_name_copy_result *result){
    if(!result)return 4;
    memset(result,0,sizeof(*result));
    Host h={.bus=bus,.result=result};
    if(setjmp(h.escape))return (int)result->status;
    if(capacity<len)boundary(&h,K(8126400));
    U count=bounded_length(&h,src,len);
    copy_short(&h,dst,src,count);
    if(count<len)zero_short(&h,dst+count,len-count);
    result->value=dst;
    result->stop=K(8189d10);
    result->returned=1;
    return 0;
}
