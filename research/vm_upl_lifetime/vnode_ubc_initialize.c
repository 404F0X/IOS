/* 21G93 vnode_create_internal -> UBC -> named VM object association. */
#include "vnode_ubc_initialize.h"
#include "object_lock.h"
#include "object_unlock.h"
#include "vnode_mount_associate.h"
#include "vnode_reference.h"
#include "../vm_bootstrap/object_initialize.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    vnode_ubc_state *state;
    vnode_ubc_result *result;
    unsigned cached_allocator;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h, unsigned status, U pc, U address, U width){
    vnode_ubc_result *r=h->result;
    r->status=status;
    r->stop=pc;
    r->missing=address;
    r->width=width;
    longjmp(h->escape,1);
}

static _Noreturn void boundary(Host *h, U pc){
    stop(h,4,pc,pc,0);
}

static U read_at(Host *h, U pc, U address, unsigned n){
    U value=0;
    const mapper_bus *b=h->bus;
    if(!b || !b->read || !b->read(b->opaque,pc,address,n,&value))
        stop(h,1,pc,address,n);
    h->result->reads++;
    return n==8 ? value : value&((UINT64_C(1)<<(8*n))-1);
}

static void write_at(Host *h, U pc, U address, unsigned n, U value){
    const mapper_bus *b=h->bus;
    if(n<8)value&=(UINT64_C(1)<<(8*n))-1;
    if(!b || !b->write || !b->write(b->opaque,pc,address,n,value))
        stop(h,2,pc,address,n);
    h->result->writes++;
}

static U zone_request(Host *h, U pc, U slot, U flags){
    U zone=read_at(h,pc,slot,8);
    U handle=read_at(h,pc+4,zone,8);
    U stats=read_at(h,pc+4,zone+8,8);
    h->result->pending=(service_table_call){
        .pc=pc+12,.target=K(8088eb0),.return_pc=pc+16,
        .defined_argument_mask=7,.arguments={handle,stats,flags}
    };
    if(!h->cached_allocator)boundary(h,K(8088eb0));
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->bus,K(8088eb0),h->result->pending.arguments,
                                  pc+16,NULL,NULL,&child);
    h->result->reads+=child.reads;
    h->result->writes+=child.writes;
    h->result->actions+=child.actions;
    h->result->pending=child.pending;
    if(child.status || !child.returned){
        U missing=child.status==4 && !child.missing ? child.stop : child.missing;
        stop(h,child.status ? child.status : 4,child.stop,missing,child.width);
    }
    return child.value;
}

static U attach_ubc(Host *h, U ubc){
    vnode_ubc_state *s=h->state;
    s->ubc=ubc;
    write_at(h,K(84aed78),s->vnode+0x78,8,ubc);
    return zone_request(h,K(84aed80),K(79d6500),0x8000);
}

static U new_ubc(Host *h, U ubc){
    write_at(h,K(84aed60),ubc+0x28,4,2);
    write_at(h,K(84aed64),ubc+0x10,8,h->state->vnode);
    write_at(h,K(84aed64),ubc+0x18,8,0);
    return attach_ubc(h,ubc);
}

static U start_vreg(Host *h, const U *x, U sp){
    vnode_ubc_state *s=h->state;
    *s=(vnode_ubc_state){.vnode=x[21],.params=x[24],.stack=sp};
    if(read_at(h,K(81a3fa0),s->params+0x30,4)){
        U flags=read_at(h,K(81a3fa8),s->vnode+0x54,4);
        write_at(h,K(81a3fb0),s->vnode+0x54,4,flags|1);
    }
    if(read_at(h,K(81a3fb4),s->params+0x34,4)){
        U flags=read_at(h,K(81a3fbc),s->vnode+0x54,4);
        write_at(h,K(81a3fc4),s->vnode+0x54,4,flags|4);
    }
    if((uint16_t)x[8]!=1)boundary(h,K(81a4054));
    s->filesize=read_at(h,K(81a3fd4),s->params+0x40,8);
    U guard=read_at(h,K(84aed08),K(ab4d000),8);
    write_at(h,K(84aed0c),sp-0x58,8,guard);
    write_at(h,K(84aed10),sp-0x240+0x18,8,0);
    U ubc=read_at(h,K(84aed18),s->vnode+0x78,8);
    if(ubc)return attach_ubc(h,ubc);
    return new_ubc(h,zone_request(h,K(84aed38),K(7a852a8),4));
}

static U new_pager(Host *h, U pager){
    vnode_ubc_state *s=h->state;
    s->pager=pager;
    write_at(h,K(84aed9c),pager+8,8,K(79d6490));
    write_at(h,K(84aed9c),pager+0x10,8,0);
    U header=read_at(h,K(84aeda4),K(700db38),8);
    write_at(h,K(84aeda8),pager,8,header);
    write_at(h,K(84aedac),pager+0x18,8,s->vnode);
    U flags=read_at(h,K(84aedb0),s->ubc+0x28,4);
    write_at(h,K(84aedb8),s->ubc+0x28,4,flags|1);
    write_at(h,K(84aedbc),s->ubc,8,pager);
    /* The object is created with the old UBC size. The file size is
     * committed to ui_size only after memory_object_create_named. */
    s->object_size=read_at(h,K(84aedc0),s->ubc+0x20,8);
    write_at(h,K(80efc4c),s->stack-0x240+0x18,8,0);
    if(!pager)boundary(h,K(80efd28));
    return zone_request(h,K(80eef6c),K(79d68a0),0x8000);
}

static void lock_object(Host *h, U entry, U ret){
    upl_object_lock_result child;
    U argument=h->state->object+(entry==K(802dc10) ? 8 : 0);
    upl_object_lock_reference(h->bus,entry,argument,ret,1,NULL,NULL,&child);
    h->result->reads+=child.reads;
    h->result->writes+=child.writes;
    h->result->actions+=child.actions;
    if(child.status || !child.returned){
        h->result->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
}

static void unlock_object(Host *h, U ret){
    upl_object_unlock_result child;
    upl_object_unlock_reference(h->bus,h->state->object+8,ret,1,NULL,NULL,&child);
    h->result->reads+=child.reads;
    h->result->writes+=child.writes;
    h->result->actions+=child.actions;
    if(child.status || !child.returned){
        h->result->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
}

static void set_pager_attributes(Host *h, U control){
    U object=h->state->object, attr=h->state->stack-0x240-0x70-0x20;
    if(control!=object)boundary(h,K(80aac94));
    write_at(h,K(80aaca8),h->state->pager+0x10,8,control);
    U first=read_at(h,K(80aacb0),K(700ea10),8);
    U second=read_at(h,K(80aacb0),K(700ea18),8);
    write_at(h,K(80aacb4),attr,8,first);
    write_at(h,K(80aacb4),attr+8,8,second);

    lock_object(h,K(80e9f58),K(80bcd70));
    (void)read_at(h,K(80bcd70),object+0x7c,4);
    (void)read_at(h,K(80bcd74),object+0x70,4);
    unlock_object(h,K(80bcd84));
    U jump=read_at(h,K(80bcda8),K(80bced4),4);
    U target=K(80bcdac)+(int32_t)jump;
    if(target!=K(80bcdf0))boundary(h,target);
    U strategy=read_at(h,K(80bcdfc),attr,4);
    U cache=read_at(h,K(80bce00),attr+8,4);
    if(strategy==3)strategy=2;
    if(strategy>6 || !(0x45u&(1u<<strategy)))boundary(h,K(80bcea8));
    lock_object(h,K(80e9f58),K(80bce54));
    U flags=read_at(h,K(80bce54),object+0x7c,4);
    write_at(h,K(80bce58),object+0x70,4,strategy);
    U updated=(flags&~UINT64_C(0x400))|(cache ? 0x400 : 0);
    write_at(h,K(80bce64),object+0x7c,4,updated);
    if(!(flags&0x100)){
        updated|=0x100;
        write_at(h,K(80bce70),object+0x7c,4,updated);
        if(flags&2)boundary(h,K(80bce78));
        write_at(h,K(80bce90),object+0x7c,4,updated&~UINT64_C(2));
    }
    unlock_object(h,K(80bce9c));
}

static void associate_object(Host *h, U object){
    vnode_ubc_state *s=h->state;
    s->object=object;
    vm_object_initialize_result init;
    vm_object_initialize_reference(h->bus,K(80eef7c),s->object_size,object,0,1,NULL,NULL,&init);
    h->result->reads+=init.reads;
    h->result->writes+=init.writes;
    h->result->actions+=init.actions;
    if(init.status || !init.initialized || init.stop!=K(80ef0a8)){
        h->result->pending=init.pending;
        stop(h,init.status ? init.status : 4,init.stop,init.missing,init.width);
    }
    if(read_at(h,K(80ef0a8),K(ab5d048),8)==object)boundary(h,K(80ef0b4));
    lock_object(h,K(802dc10),K(80ef110));
    U flags=read_at(h,K(80ef110),object+0x7c,4);
    write_at(h,K(80ef11c),object+0x7c,4,flags&~UINT64_C(0xa00));
    write_at(h,K(80ef124),object+0x70,4,5);

    U ops=read_at(h,K(80ef128),s->pager+8,8);
    U ref=read_at(h,K(80ef12c),ops,8);
    if(ref!=K(80aad90))boundary(h,ref);
    uint32_t old=(uint32_t)read_at(h,K(80aada4),s->pager+4,4);
    write_at(h,K(80aada4),s->pager+4,4,old+1u);
    if(old+UINT32_C(0xf0000001)<=UINT32_C(0xf0000001))boundary(h,K(80aadc0));
    flags=read_at(h,K(80ef13c),object+0x7c,4);
    write_at(h,K(80ef140),object+0x50,8,s->pager);
    write_at(h,K(80ef144),object+0x68,8,object);
    write_at(h,K(80ef150),object+0x7c,4,(flags&~UINT64_C(0x100))|0x40);
    unlock_object(h,K(80ef160));

    U control=read_at(h,K(80ef160),object+0x68,8);
    ops=read_at(h,K(80ef164),s->pager+8,8);
    U setup=read_at(h,K(80ef168),ops+0x10,8);
    if(setup!=K(80aac94))boundary(h,setup);
    set_pager_attributes(h,control);

    if(read_at(h,K(80ef17c),K(ab5d048),8)==object)boundary(h,K(80ef188));
    lock_object(h,K(802dc10),K(80ef1e4));
    flags=read_at(h,K(80ef1e4),object+0x7c,4)|0x400000;
    if(flags&0x800)boundary(h,K(80ef1f8));
    flags|=0x80;
    write_at(h,K(80ef220),object+0x7c,4,flags);
    if(flags&1)boundary(h,K(80ef228));
    write_at(h,K(80ef240),object+0x7c,4,flags&~UINT64_C(1));
    unlock_object(h,K(80ef24c));

    if(read_at(h,K(80efc6c),K(ab5d048),8)==object)boundary(h,K(80efc78));
    lock_object(h,K(802dc10),K(80efcd8));
    flags=read_at(h,K(80efcd8),object+0x7c,4);
    write_at(h,K(80efce0),object+0x7c,4,flags|0x400000);
    if(!(flags&0x100))boundary(h,K(80efce8));
    control=read_at(h,K(80efd10),object+0x68,8);
    write_at(h,K(80efd14),s->stack-0x240+0x18,8,control);
    unlock_object(h,K(80efd20));
}

static void finish_vreg(Host *h){
    vnode_ubc_state *s=h->state;
    uint32_t refs=(uint32_t)read_at(h,K(80aad1c),s->pager+4,4);
    write_at(h,K(80aad1c),s->pager+4,4,refs-1u);
    if(!refs)boundary(h,K(80aad3c));
    if(refs==1)boundary(h,K(80aad40));

    U control=read_at(h,K(84aeddc),s->stack-0x240+0x18,8);
    write_at(h,K(84aede0),s->ubc+8,8,control);
    U flags=read_at(h,K(84aede4),s->ubc+0x28,4);
    write_at(h,K(84aedec),s->ubc+0x28,4,flags|4);
    write_at(h,K(84aee64),s->ubc+0x20,8,s->filesize);
    U local=read_at(h,K(84aee68),s->vnode+0x58,2);
    write_at(h,K(84aee70),s->vnode+0x58,2,local|0x2000);
    U saved=read_at(h,K(84aee74),s->stack-0x58,8);
    if(read_at(h,K(84aee80),K(ab4d000),8)!=saved)boundary(h,K(84aeed4));
    h->result->ubc_returned=1;
    U mount=read_at(h,K(81a4010),s->params,8);
    U io=read_at(h,K(81a4014),mount+0x928,1);
    h->result->stop=io&4 ? K(81a401c) : K(81a4054);
}

/* Resume the VREG caller after the mount initialization writer has run. */
static void mount_vreg(Host *h, const U x[31], U sp){
    U vp=x[21],params=x[24],cnp=x[23];
    U flags=read_at(h,K(81a4054),vp+0x54,4);
    write_at(h,K(81a405c),vp+0x54,4,flags&~UINT64_C(0x20000000));
    U type=read_at(h,K(81a4060),vp+0x70,2);
    if(type!=1)boundary(h,K(81a4064));
    write_at(h,K(81a4678),x[20],8,vp);
    if(read_at(h,K(81a467c),params+0x50,1)&4){
        U local=read_at(h,K(81a4684),vp+0x58,2);
        write_at(h,K(81a468c),vp+0x58,2,local|0x8000);
    }
    U mount=read_at(h,K(81a4690),params,8);
    if(mount){
        if(read_at(h,K(81a4698),mount+0x76,1)&0x10){
            flags=read_at(h,K(81a46a0),vp+0x54,4);
            write_at(h,K(81a46a8),vp+0x54,4,flags|0x80000);
        }
        if(read_at(h,K(81a46b0),vp+0x18,8)!=0xdeadb)boundary(h,K(81a4b94));
        U args[31]={0};
        args[0]=vp;
        args[1]=read_at(h,K(81a46c0),params,8);
        args[20]=x[20];
        args[21]=vp;
        args[22]=x[22];
        args[29]=x[29];
        args[30]=K(81a46cc);
        vfs_vnode_mount_associate_result child;
        vfs_vnode_mount_associate_reference(h->bus,args,sp,args[30],7,NULL,NULL,&child);
        h->result->reads+=child.reads;
        h->result->writes+=child.writes;
        h->result->actions+=child.actions;
        if(child.status || !child.returned){
            h->result->pending=child.pending;
            stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
        }
    }
    if(x[26])boundary(h,K(81a46d0));
    if(!cnp)boundary(h,K(81a4748));
    U name=read_at(h,K(81a4720),cnp+0x28,8);
    U length=read_at(h,K(81a4724),cnp+0x30,4);
    U hash=read_at(h,K(81a4724),cnp+0x34,4);
    h->result->pending=(service_table_call){
        .pc=K(81a472c),.target=K(8189944),.return_pc=K(81a4730),
        .defined_argument_mask=15,.arguments={name,length,hash,0}
    };
    boundary(h,K(8189944));
}

static void mark_file_cache(Host *h, U object){
    if(!object)return;
    h->state->object=object;
    lock_object(h,K(80e9f58),K(80bd2ec));
    if(read_at(h,K(80bd2f4),K(7a67c70),1)){
        U flags=read_at(h,K(80bd2fc),object+0xac,4);
        if(!(flags&0x02000000)){
            write_at(h,K(80bd308),object+0xac,4,flags|0x02000000);
            U pages=read_at(h,K(80bd30c),object+0x2c,4);
            U total=read_at(h,K(80bd314),K(aba0c00),4);
            write_at(h,K(80bd34c),K(aba0c00),4,total+pages);
        }
    }
    unlock_object(h,K(81a4814));
}

static void apply_creation_policy(Host *h, U vp){
    vfs_vnode_reference_result context;
    vfs_vnode_reference(h->bus,K(8090af4),0,K(81a4760),1,NULL,NULL,&context);
    h->result->reads+=context.reads;
    h->result->writes+=context.writes;
    h->result->actions+=context.actions;
    if(context.status || !context.returned){
        h->result->pending=context.pending;
        stop(h,context.status ? context.status : 4,context.stop,context.missing,context.width);
    }
    U process=read_at(h,K(81a4760),context.value+0x18,8);
    if(!process)boundary(h,K(81a49fc));
    U rapid=read_at(h,K(81a4768),process+0x45a,1)&0x40;
    if(!rapid){
        U thread=0;
        const mapper_bus *bus=h->bus;
        if(!bus->action || !bus->action(bus->opaque,MAPPER_MRS,K(81a4770),UINT64_C(0xd538d088),&thread))
            stop(h,3,K(81a4770),UINT64_C(0xd538d088),0);
        h->result->actions++;
        rapid=read_at(h,K(81a4774),thread+0x669,1)&0xc;
    }
    if(rapid){
        U flags=read_at(h,K(81a4780),vp+0x54,4);
        write_at(h,K(81a4788),vp+0x54,4,flags|0x10);
    }
    U mode=read_at(h,K(81a4790),K(7a67c70),1);
    if(mode==1)boundary(h,K(81a47a4));
    if(mode!=2 || read_at(h,K(81a47d8),vp+0x70,2)!=1)return;
    U ubc=read_at(h,K(81a47e8),vp+0x78,8);
    mark_file_cache(h,ubc ? read_at(h,K(81a4800),ubc+8,8) : 0);
}

int vnode_ubc_complete_reference(const mapper_bus *bus, const U x[31],
    U caller_pc, unsigned profile, vnode_ubc_state *state, U *value, vnode_ubc_result *result){
    if(!result)return 4;
    memset(result,0,sizeof(*result));
    Host h={.bus=bus,.state=state,.result=result};
    if(setjmp(h.escape))return (int)result->status;
    if(!x || !state || !value)boundary(&h,K(8090af4));
    if(profile!=7)stop(&h,3,K(8090af4),profile,0);
    apply_creation_policy(&h,x[21]);
    if((uint32_t)x[19])boundary(&h,K(81a4818));
    *value=0;
    result->stop=caller_pc;
    return 0;
}

int vnode_ubc_initialize_reference(const mapper_bus *bus, U entry,
    const U x[31], U sp, unsigned profile, vnode_ubc_state *state, vnode_ubc_result *result){
    if(!result)return 4;
    memset(result,0,sizeof(*result));
    Host h={.bus=bus,.state=state,.result=result,.cached_allocator=profile==15};
    if(setjmp(h.escape))return (int)result->status;
    if(!x || !state)boundary(&h,entry);
    if(profile!=7 && profile!=15)stop(&h,3,entry,profile,0);
    U pager;
    switch(entry){
    case K(81a4014):
        if(read_at(&h,K(81a4014),x[8]+0x928,1)&4)boundary(&h,K(81a401c));
        /* fall through */
    case K(81a4054):
        mount_vreg(&h,x,sp);
        return 0;
    case K(81a3fa0):
        pager=start_vreg(&h,x,sp);
        break;
    case K(84aed48):
        pager=new_ubc(&h,x[0]);
        break;
    case K(84aed90):
        pager=x[0];
        break;
    case K(80eef7c):
        associate_object(&h,x[0]);
        finish_vreg(&h);
        return 0;
    default:
        boundary(&h,entry);
    }
    U object=new_pager(&h,pager);
    associate_object(&h,object);
    finish_vreg(&h);
    return 0;
}
