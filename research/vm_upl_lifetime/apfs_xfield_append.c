/* Ordinary empty APFS xfield append, 21G93 A816844..A816BBC.
 * Persistent memory accesses retain original PCs, widths and ordering. */
#include "apfs_xfield_append.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_xfield_result *out;
    unsigned cached_allocator;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h, unsigned status, U pc, U address, U width) {
    h->out->status=status;h->out->stop=pc;
    h->out->missing=address;h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) {stop(h,4,pc,pc,0);}
static U rd(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(width*8))-1);
}
static void wr(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(width*8))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static void account(Host *h,U pc,U size) {
    U old=rd(h,pc,K(ae14de0),8);
    wr(h,pc,K(ae14de0),8,old+size);
}
static _Noreturn void allocate(Host *h,U pc,U size,U ret) {
    /* IOMalloc at 85ED478 lowers this request at 85ED4A4. */
    h->out->pending=(service_table_call){.pc=pc,.target=K(85ed478),
        .arguments={size},.defined_argument_mask=1,.return_pc=ret};
    U args[4]={K(7ad5e60),size,0x31000,0};
    iomalloc_allocator_result child;
    if(h->cached_allocator)
        iomalloc_zone_cache_reference(h->bus,K(8026c54),args,K(85ed4a8),NULL,NULL,&child);
    else
        iomalloc_allocator_reference(h->bus,K(8026c54),args,K(85ed4a8),NULL,NULL,&child);
    h->out->reads+=child.reads;h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.pending.target)h->out->pending=child.pending;
    if(child.status)stop(h,child.status,child.stop,child.missing,child.width);
    if(h->cached_allocator && child.returned){
        if(child.value){
            U total=rd(h,K(85ed4b4),K(aba38a8),8);
            wr(h,K(85ed4b4),K(aba38a8),8,total+size);
        }
        memset(&h->out->pending,0,sizeof(h->out->pending));
        h->out->value=child.value;
        h->out->returned=1;
        stop(h,0,ret,0,0);
    }
    boundary(h,ret);
}
static void request_data(Host *h,U table) {
    U used=rd(h,K(a8169c0),table+4,2);
    if(used)boundary(h,K(a8169c4));
    U capacity=rd(h,K(a8169d0),table+6,2);
    if(capacity)boundary(h,K(a8169d8));
    /* A8169E4 enters the real data-growth helper. */
    capacity=rd(h,K(a816b20),table+6,2);
    if(capacity)boundary(h,K(a816b24));
    allocate(h,K(a816b34),40,K(a816b38));
}
static void descriptors_returned(Host *h,const U x[31]) {
    if(!x[0])boundary(h,K(a816a50));
    U table=x[21],storage=x[0];
    if(x[19]!=40 || x[22]!=0x20 || x[23]!=8 || x[25]!=16 ||
       x[26]!=0 || x[27]!=4)boundary(h,K(a816960));
    account(h,K(a816970),16);
    U old=rd(h,K(a816974),table+8,8);
    if(old)boundary(h,K(a81697c));
    wr(h,K(a8169b8),table+8,8,storage);
    wr(h,K(a8169bc),table+2,2,4);
    request_data(h,table);
}
static void data_returned(Host *h,const U x[31]) {
    if(!x[0])boundary(h,K(a816b94));
    U table=x[20],storage=x[0],source=x[24];
    if(x[19]!=40 || x[22]!=0x20 || x[23]!=8 || x[25]!=40 || x[26]!=0)
        boundary(h,K(a816b38));
    account(h,K(a816b48),40);
    U old=rd(h,K(a816b4c),table+16,8);
    if(old)boundary(h,K(a816b50));
    wr(h,K(a816b88),table+16,8,storage);
    wr(h,K(a816b8c),table+6,2,40);
    /* The helper returns to A8169E8; live outer registers are recovered
     * explicitly by the continuation ABI instead of a fabricated stack. */
    U used=rd(h,K(a8169ec),table+4,2);
    if(used)boundary(h,K(a8169f0));
    U descriptors=rd(h,K(a8169f0),table+8,8);
    U data=rd(h,K(a8169f0),table+16,8);
    wr(h,K(a8169f8),descriptors,1,8);
    wr(h,K(a8169fc),descriptors+1,1,0x20);
    wr(h,K(a816a00),descriptors+2,2,40);
    U count=rd(h,K(a816a04),table,2);
    wr(h,K(a816a0c),table,2,(uint32_t)(count+1));
    wr(h,K(a816a18),table+4,2,40);
    if(!data)boundary(h,K(a816ae8));
    /* 40-byte nonoverlapping memcpy: the real small-copy loop does one
     * LDR/STR pair per eight bytes, without preloading later source data. */
    if(data-source<40)boundary(h,K(7fc0b2c));
    for(unsigned j=0;j<40;j+=8) {
        U value=rd(h,K(7fc0af8),source+j,8);
        wr(h,K(7fc0afc),data+j,8,value);
    }
    h->out->value=0;h->out->stop=K(a709750);h->out->returned=1;
}
/* The constructor reserves four descriptors and an 8-byte-aligned name
 * area. Each allocator return resumes with X19=table and X20=length. */
static void init_table(Host *h,U entry,const U x[31]) {
    if(entry==K(a8163b4)){
        wr(h,K(a8163c8),x[0],8,0);
        wr(h,K(a8163c8),x[0]+8,8,0);
        wr(h,K(a8163cc),x[0]+16,8,0);
        if(!x[1])boundary(h,K(a816470));
        wr(h,K(a8163e0),x[0]+2,2,4);
        allocate(h,K(a8163e8),16,K(a8163ec));
    }
    U table=x[19];
    if(entry==K(a8163ec)){
        U bytes=rd(h,K(a8163ec),table+2,2)*4;
        if(!x[0])boundary(h,K(a816408));
        account(h,K(a816400),bytes);
        wr(h,K(a816424),table+8,8,x[0]);
        U capacity=(x[20]+7)&0xfff8;
        wr(h,K(a816430),table+6,2,capacity);
        allocate(h,K(a816438),capacity,K(a81643c));
    }
    U bytes=rd(h,K(a81643c),table+6,2);
    if(!x[0])boundary(h,K(a816450));
    account(h,K(a816444),bytes);
    wr(h,K(a816448),table+16,8,x[0]);
    h->out->returned=1;
    h->out->stop=K(a708f08);
}

static void append_name(Host *h,const U x[31]) {
    U table=x[0],source=x[3],length=x[4];
    if(rd(h,K(a816878),table,2))boundary(h,K(a816880));
    if(!rd(h,K(a816944),table+2,2))boundary(h,K(a816950));
    U used=rd(h,K(a8169c0),table+4,2);
    U rounded=(length+7)&~UINT64_C(7);
    if(used+rounded>rd(h,K(a8169d0),table+6,2))boundary(h,K(a8169dc));
    U descriptor=rd(h,K(a8169f0),table+8,8);
    U data=rd(h,K(a8169f0),table+16,8)+used;
    wr(h,K(a8169f8),descriptor,1,x[1]);
    wr(h,K(a8169fc),descriptor+1,1,x[2]);
    wr(h,K(a816a00),descriptor+2,2,length);
    U count=rd(h,K(a816a04),table,2);
    wr(h,K(a816a0c),table,2,count+1);
    wr(h,K(a816a18),table+4,2,used+rounded);
    if(!data)boundary(h,K(a816ae8));
    if(data-source<length)boundary(h,K(7fc0b2c));
    if(length>=64)boundary(h,K(7fc0a74));
    for(U i=0;i<length;){
        unsigned width=length-i>=8?8:1;
        U v=rd(h,width==8?K(7fc0af8):K(7fc0b10),source+i,width);
        wr(h,width==8?K(7fc0afc):K(7fc0b14),data+i,width,v);
        i+=width;
    }
    for(U i=length;i<rounded;i++)wr(h,K(7fc0d10),data+i,1,0);
    h->out->returned=1;
    h->out->stop=x[30];
}

static void run(Host *h,U entry,const U x[31]) {
    if(entry==K(a8163b4)||entry==K(a8163ec)||entry==K(a81643c)){
        init_table(h,entry,x);
        return;
    }
    if(entry==K(a816960)) {descriptors_returned(h,x);return;}
    if(entry==K(a816b38)) {data_returned(h,x);return;}
    if(entry!=K(a816844))boundary(h,entry);
    if(x[1]==4 && x[2]==2){append_name(h,x);return;}
    if(x[1]!=8 || x[2]!=0x20 || x[4]!=40)boundary(h,entry);
    U count=rd(h,K(a816878),x[0],2);
    if(count)boundary(h,K(a816880));
    U capacity=rd(h,K(a816944),x[0]+2,2);
    if(capacity)boundary(h,K(a8169c0));
    allocate(h,K(a81695c),16,K(a816960));
}
int apfs_xfield_append_reference(const mapper_bus *bus,U entry,
    const U x[31],unsigned profile,apfs_xfield_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out,.cached_allocator=profile==15};
    if(!setjmp(h.escape)) {
        if(!x)boundary(&h,entry);
        if(profile!=7 && profile!=15)stop(&h,3,entry,profile,0);
        run(&h,entry,x);
    }
    return (int)out->status;
}
