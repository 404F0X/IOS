/* 21G93/21G101 APFS ordinary-file vnode parameter production. */
#include "apfs_source_params.h"
#include "object_lock.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    apfs_vnode_prepare_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width) {
    h->out->status=status;h->out->stop=pc;
    h->out->missing=address;h->out->width=width;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(Host *h,U pc) { stop(h,4,pc,pc,0); }
static U rd(Host *h,U pc,U address,unsigned width) {
    U value=0;
    if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width<8?value&((UINT64_C(1)<<(8*width))-1):value;
}
static void wr(Host *h,U pc,U address,unsigned width,U value) {
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}
static void zero_quad(Host *h,U pc,U address) {
    wr(h,pc,address,8,0);wr(h,pc,address+8,8,0);
}

static void file_size(Host *h,U inode,U output) {
    if(rd(h,K(a7ac27c),inode+0x148,2))boundary(h,K(a7ac284));
    if(rd(h,K(a73cfbc),inode+0x20,8))boundary(h,K(a73cfe0));
    U flags=rd(h,K(a73cfcc),inode+0x9e,1);
    if(flags&4) {
        U size=rd(h,K(a73d01c),inode+0xe0,8);
        wr(h,K(a73d020),output,8,size);
        if(size>>55)boundary(h,K(a73d02c));
    } else {
        wr(h,K(a73d078),output,8,0);
    }
}

static void run(Host *h,const U x[31],U sp) {
    U fp=x[29],params=fp-0xe0,inode=x[21];
    if(x[26]!=params)boundary(h,K(a7429bc));
    zero_quad(h,K(a7429c0),x[26]+0x28);
    zero_quad(h,K(a7429c4),x[26]+0x48);
    zero_quad(h,K(a7429c8),x[26]+0x38);
    zero_quad(h,K(a7429cc),x[26]+0x18);
    zero_quad(h,K(a7429d0),x[26]+8);
    U mount=rd(h,K(a7429d4),x[20]+0x370,8);
    U ops=rd(h,K(a7429dc),K(ae14dd8),8);
    wr(h,K(a7429e0),params,8,mount);
    wr(h,K(a7429e4),fp-0xb8,8,ops);
    U mode=rd(h,K(a7429e8),inode+0x88,2);
    unsigned index=(((unsigned)mode&0xf000)-0x1000)>>12;
    U target=K(a742a48);
    if(index<=11)target=K(a742a14)+(int32_t)rd(h,K(a742a10),K(a742fa4)+index*4,4);
    if(target!=K(a742a48))boundary(h,target);
    wr(h,K(a742a80),fp-0xd8,4,1);
    U parent=rd(h,K(a742a8c),sp+0x40,8);
    wr(h,K(a742a90),fp-0xd0,8,K(799b43d));
    wr(h,K(a742a90),fp-0xc8,8,parent);
    wr(h,K(a742a94),fp-0xc0,8,inode);
    U flags=rd(h,K(a742a98),inode+0x7c,4);
    wr(h,K(a742aac),fp-0x90,4,flags&0x800000?7:5);
    file_size(h,inode,params+0x40);
    if(!x[19])boundary(h,K(a742ad0));
    if(x[27])boundary(h,K(a742be0));
    wr(h,K(a742c30),fp-0x98,8,x[19]);
    flags=rd(h,K(a742c34),x[19]+4,4);
    wr(h,K(a742c3c),x[19]+4,4,flags|0x4000);
    upl_object_lock_result locked;
    upl_object_lock_reference(h->bus,K(802dc10),inode+0xa0,K(a742c4c),1,NULL,NULL,&locked);
    h->out->reads+=locked.reads;h->out->writes+=locked.writes;
    h->out->actions+=locked.actions;
    if(locked.status||!locked.returned) {
        h->out->pending=locked.pending;
        stop(h,locked.status?locked.status:4,locked.stop,locked.missing,locked.width);
    }
    if(!x[22])boundary(h,K(a742cf0));
    h->out->pending=(service_table_call){.pc=K(a742c60),.target=K(81a9158),
        .return_pc=K(a742c64),.arguments={0,0x58,params,fp+0x10},.defined_argument_mask=15};
    h->out->params=params;h->out->node=inode;h->out->source_inode=inode;
    h->out->vtype=1;h->out->prepared=1;
    boundary(h,K(81a9158));
}

int apfs_source_params_reference(const mapper_bus *bus,const U x[31],U sp,
    unsigned profile,apfs_vnode_prepare_result *out) {
    if(!out)return 4;
    memset(out,0,sizeof(*out));Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,K(a7429bc));
    if(profile!=7)stop(&h,3,K(a7429bc),profile,0);
    run(&h,x,sp);
    return (int)out->status;
}
