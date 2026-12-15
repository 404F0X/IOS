/* XNU vfs_cache.c, with the PC and access widths of the 21G93 KC. */
#include "vfs_string_cache.h"
#include "vfs_name_copy.h"
#include "mount_initialize.h"
#include "object_lock.h"
#include "object_unlock.h"
#include "page_release.h"
#include "../vm_bootstrap/macho_query.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000) + UINT64_C(0x##x))
typedef struct {
    const mapper_bus *bus;
    vfs_string_state *state;
    vfs_string_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h, unsigned status, U pc, U address, U width){
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=address;
    h->out->width=width;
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
    h->out->reads++;
    return width==8 ? value : value&((UINT64_C(1)<<(8*width))-1);
}

static void write_at(Host *h, U pc, U address, unsigned width, U value){
    const mapper_bus *b=h->bus;
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!b || !b->write || !b->write(b->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}

static U current_thread(Host *h, U pc, U word){
    const mapper_bus *b=h->bus;
    U thread=0;
    if(!b || !b->action || !b->action(b->opaque,MAPPER_MRS,pc,word,&thread))
        stop(h,3,pc,word,0);
    h->out->actions++;
    return thread;
}

static uint32_t increment(Host *h, U pc, U address){
    uint32_t old=(uint32_t)read_at(h,pc,address,4);
    write_at(h,pc,address,4,old+1u);
    return old;
}

static void group_reference(Host *h, U pc, U group, U fault){
    uint32_t refs=increment(h,pc,group);
    if(refs+UINT32_C(0xf0000001)<=UINT32_C(0xf0000001))boundary(h,fault);
}

static void startup_lock(Host *h, U descriptor){
    U lock=read_at(h,K(87303c4),descriptor,8);
    U group=read_at(h,K(87303c4),descriptor+8,8);
    U attr=read_at(h,K(87303d0),descriptor+16,8);
    U bits=read_at(h,K(87303dc),attr ? attr : K(79d1cc0),4);
    U type=read_at(h,K(87303f4),K(700da10),8);
    write_at(h,K(87303f8),lock,8,type);
    write_at(h,K(87303fc),lock+8,2,0);
    write_at(h,K(8730400),lock+10,2,0x42^((bits>>15)&2));
    write_at(h,K(8730404),lock+12,4,0);
    increment(h,K(8730410),group+0x14);
    if(read_at(h,K(8730414),group+4,4)>>31)
        group_reference(h,K(873041c),group,K(8730438));
}

static void publish_table(Host *h, U table){
    if(table)write_at(h,K(818d5a4),K(abec7d8),8,0x7ff);
    write_at(h,K(818d5b0),K(abec7e0),8,table);
    U bits=read_at(h,K(818d5b8),K(ab419c8),4);
    for(U offset=0;offset<0x4000;offset+=16){
        U mutex=K(ab82998)+offset;
        write_at(h,K(818d5f4),mutex,4,0x22000000);
        write_at(h,K(818d5f4),mutex+4,4,bits);
        write_at(h,K(818d5f8),mutex+8,8,0);
        increment(h,K(818d5fc),K(ab419d4));
        if(bits>>31)group_reference(h,K(818d604),K(ab419c4),K(818d614));
    }
    h->out->stop=K(818d620);
}

static U allocate(Host *h, U target, U a, U b, U flags, U ret){
    U args[4]={a,b,flags,0};
    iomalloc_allocator_result child;
    if(ret==K(818d598))
        iomalloc_allocator_reference(h->bus,target,args,ret,NULL,NULL,&child);
    else
        iomalloc_zone_cache_reference(h->bus,target,args,ret,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    h->out->pending=child.pending;
    if(child.status)stop(h,child.status,child.stop,child.missing,child.width);
    if(!child.returned)boundary(h,ret);
    return child.value;
}

/* The length is a byte count. XNU hashes a NUL-terminated string when
 * that count is zero; zero is reserved for "hash not computed". */
static uint32_t name_hash(Host *h, U name, uint32_t length){
    uint32_t hash=0;
    if(length){
        for(uint32_t i=0;i<length;i++){
            U byte=read_at(h,K(81899ac),name+i,1);
            U index=(hash>>24)^byte;
            hash=(uint32_t)read_at(h,K(81899b4),K(abec3d8)+4*index,4)^(hash<<8);
        }
    }else{
        U byte=read_at(h,K(81899dc),name,1);
        while(byte){
            U index=(hash>>24)^byte;
            hash=(uint32_t)read_at(h,K(81899f8),K(abec3d8)+4*index,4)^(hash<<8);
            byte=read_at(h,K(8189a00),++name,1);
        }
    }
    return hash ? hash : 1;
}

static void acquire_bucket(Host *h, U sp){
    vfs_string_state *s=h->state;
    vfs_mount_initialize_result shared;
    vfs_shared_lock_reference(h->bus,K(ab82948),sp,sp+0x80,K(8189a28),7,&shared);
    h->out->reads+=shared.reads;
    h->out->writes+=shared.writes;
    h->out->actions+=shared.actions;
    if(shared.status || !shared.returned){
        h->out->pending=shared.pending;
        stop(h,shared.status ? shared.status : 4,shared.stop,shared.missing,shared.width);
    }
    uint32_t filled=(uint32_t)read_at(h,K(8189a2c),K(abec7e8),4);
    U mask=read_at(h,K(8189a38),K(abec7d8),8);
    if((mask+1)*3 <= (filled<<2))boundary(h,K(8189a50));
    uint32_t index=(uint32_t)(s->hash&mask);
    U table=read_at(h,K(8189bd0),K(abec7e0),8);
    s->bucket=table+8*(U)index;
    s->mutex=K(ab82998)+16*(index&0x3ff);
    s->thread=current_thread(h,K(8189be4),UINT64_C(0xd538d096));
    U token=read_at(h,K(8189be8),s->thread+0x4a0,4);
    U depth=read_at(h,K(8189bec),s->thread+0x1a8,4);
    write_at(h,K(8189bf4),s->thread+0x1a8,4,depth+1);
    U old=read_at(h,K(8189c00),s->mutex+8,8);
    write_at(h,K(8189c00),s->mutex+8,8,old ? old : token|0x30000000);
    if(old)boundary(h,K(8189c7c));
}

static void convert_spin(Host *h){
    U lock=h->state->mutex;
    U bits=read_at(h,K(802cc24),lock+8,8);
    U thread=current_thread(h,K(802cc28),UINT64_C(0xd538d081));
    U token=read_at(h,K(802cc2c),thread+0x4a0,4);
    if((bits&0xfffffff)!=token)boundary(h,K(802cc88));
    if(!(bits&0x20000000))return;
    write_at(h,K(802cc4c),lock+8,4,bits&0xcfffffff);
    U depth=read_at(h,K(802cc50),thread+0x1a8,4);
    if(!depth)boundary(h,K(802cc7c));
    write_at(h,K(802cc5c),thread+0x1a8,4,depth-1);
    if(depth==1){
        U cpu=read_at(h,K(802cc64),thread+0x1a0,8);
        if(read_at(h,K(802cc68),cpu+0x44,1)&4)boundary(h,K(802cc80));
    }
    thread=current_thread(h,K(807f06c),UINT64_C(0xd538d088));
    U deferred=read_at(h,K(807f070),thread+0x38,8);
    (void)read_at(h,K(807f074),thread+0x514,1);
    write_at(h,K(807f078),thread+0x38,8,0);
    write_at(h,K(807f07c),thread+0x514,1,0);
    if(deferred)boundary(h,K(807f084));
}

static void release_rw(Host *h,U lock,U ret){
    upl_object_unlock_result shared;
    upl_object_unlock_reference(h->bus,lock,ret,1,NULL,NULL,&shared);
    h->out->reads+=shared.reads;
    h->out->writes+=shared.writes;
    h->out->actions+=shared.actions;
    if(shared.status || !shared.returned){
        h->out->pending=shared.pending;
        stop(h,shared.status ? shared.status : 4,shared.stop,shared.missing,shared.width);
    }
}

static void release_bucket(Host *h,int removing){
    vfs_string_state *s=h->state;
    U token=read_at(h,removing?K(818a1dc):K(8189d64),s->thread+0x4a0,4);
    U pc=removing?K(818a1e8):K(8189d70);
    U old=read_at(h,pc,s->mutex+8,4);
    /* The serialized CPU also records the unchanged CASL write on mismatch. */
    write_at(h,pc,s->mutex+8,4,old==token ? 0 : old);
    if(old!=token){
        vm_page_release_result slow;
        vm_page_release_unlock_reference(h->bus,s->mutex,s->thread,old,
                                         removing?K(818a320):K(8189db8),1,NULL,NULL,&slow);
        h->out->reads+=slow.reads;
        h->out->writes+=slow.writes;
        h->out->actions+=slow.actions;
        if(slow.status || !slow.unlocked){
            h->out->pending=slow.pending;
            stop(h,slow.status ? slow.status : 4,slow.stop,slow.missing,slow.width);
        }
    }
    release_rw(h,K(ab82948),removing?K(818a200):K(8189d88));
}

static void finish(Host *h){
    vfs_string_state *s=h->state;
    if(s->extra==1){
        U refs=read_at(h,K(8189d58),s->entry+0x1c,4);
        write_at(h,K(8189d60),s->entry+0x1c,4,refs+1);
    }
    release_bucket(h,0);
    h->out->value=read_at(h,K(8189d88),s->entry+0x10,8);
    h->out->stop=s->return_pc;
    h->out->returned=1;
}

static void insert(Host *h,U buffer);

static void allocate_name(Host *h,U entry){
    vfs_string_state *s=h->state;
    s->entry=entry;
    if(!read_at(h,K(8189ccc),s->bucket,8))
        increment(h,K(8189ce0),K(abec7e8));
    U buffer=allocate(h,K(8026c54),K(7ad5e60),s->length+1,0,K(8189cfc));
    insert(h,buffer);
}

static void lookup(Host *h, const U x[31], U sp){
    vfs_string_state *s=h->state;
    uint32_t length=(uint32_t)x[1];
    if(length>1024)length=1024;
    if(length && !read_at(h,K(8189988),x[0]+length-1,1))length--;
    *s=(vfs_string_state){.name=x[0],.length=length,.hash=(uint32_t)x[2],
                          .extra=(uint32_t)x[3],.return_pc=x[30]};
    if(!s->hash)s->hash=name_hash(h,s->name,length);
    acquire_bucket(h,sp-0x90);
    U item=read_at(h,K(8189c0c),s->bucket,8);
    while(item){
        U text=read_at(h,K(8189c24),item+0x10,8);
        U cmp[31]={text,s->name,length};
        cmp[29]=sp-0x10;
        cmp[30]=K(8189c38);
        macho_query_result child;
        vm_macho_query_reference(h->bus,K(7fc6950),cmp,sp-0x90,cmp[30],7,NULL,NULL,&child);
        h->out->reads+=child.reads;
        h->out->writes+=child.writes;
        if(child.status || !child.returned)
            stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
        if(!(uint32_t)child.value && !read_at(h,K(8189c3c),text+length,1)){
            U refs=read_at(h,K(8189c44),item+0x1c,4);
            write_at(h,K(8189c4c),item+0x1c,4,refs+1);
            s->entry=item;
            finish(h);
            return;
        }
        item=read_at(h,K(8189c1c),item,8);
    }
    convert_spin(h);
    U smr=read_at(h,K(8189ca4),K(7a67c64),4);
    U zone=read_at(h,K(8189cac),K(7a66f20),8);
    U handle=read_at(h,K(8189cb0),zone,8);
    U stats=read_at(h,K(8189cb0),zone+8,8);
    U entry=allocate(h,K(8088eb0),handle,stats,smr ? 0x8004 : 0,K(8189cc8));
    allocate_name(h,entry);
}

static void insert(Host *h, U buffer){
    vfs_string_state *s=h->state;
    vfs_name_copy_result copy;
    vfs_name_copy_reference(h->bus,buffer,s->name,s->length,s->length+1,&copy);
    h->out->reads+=copy.reads;
    h->out->writes+=copy.writes;
    if(copy.status || !copy.returned)
        stop(h,copy.status ? copy.status : 4,copy.stop,copy.missing,copy.width);
    write_at(h,K(8189d10),copy.value+s->length,1,0);
    write_at(h,K(8189d14),s->entry+0x10,8,copy.value);
    write_at(h,K(8189d1c),s->entry+0x18,4,s->length+1);
    write_at(h,K(8189d1c),s->entry+0x1c,4,1);
    U first=read_at(h,K(8189d20),s->bucket,8);
    if(first){
        if(read_at(h,K(8189d28),first+8,8)!=s->bucket)boundary(h,K(8189dbc));
        write_at(h,K(8189d34),s->entry,8,first);
        first=read_at(h,K(8189d38),s->bucket,8);
        write_at(h,K(8189d3c),first+8,8,s->entry);
    }else{
        write_at(h,K(8189d44),s->entry,8,0);
    }
    write_at(h,K(8189d48),s->bucket,8,s->entry);
    write_at(h,K(8189d4c),s->entry+8,8,s->bucket);
    finish(h);
}

static void publish_name(Host *h, const U x[31]){
    U vp=x[21];
    write_at(h,K(81a4730),vp+0xb8,8,x[0]);
    if(read_at(h,K(81a4734),x[23]+7,1)&2){
        U flags=read_at(h,K(81a473c),vp+0x54,4);
        write_at(h,K(81a4744),vp+0x54,4,flags|0x200000);
    }
    if(!(read_at(h,K(81a4748),x[24]+0x50,1)&2)){
        U flags=read_at(h,K(81a4750),vp+0x54,4);
        write_at(h,K(81a4758),vp+0x54,4,flags|0x4000);
    }
    h->out->pending=(service_table_call){.pc=K(81a475c),.target=K(8090af4),.return_pc=K(81a4760)};
    boundary(h,K(8090af4));
}

/* 808D49C uses the existing per-CPU free magazine without clearing
 * the name pointer: the string allocation is kept with its cache entry. */
static void put_name_slot(Host *h,U zone,U entry){
    U thread=current_thread(h,K(808d4ac),0xd538d089);
    U depth=read_at(h,K(808d4b0),thread+0x1a8,4);
    write_at(h,K(808d4b8),thread+0x1a8,4,depth+1);
    U cpu=read_at(h,K(808d4bc),thread+0x1a0,8);
    U delta=(U)(uint32_t)(int16_t)read_at(h,K(808d4c0),cpu,2)<<14;
    U size=read_at(h,K(808d4c4),zone+0x34,2);
    U stats=read_at(h,K(808d4c8),zone+8,8)+delta;
    U freed=read_at(h,K(808d4d4),stats+8,8);
    write_at(h,K(808d4dc),stats+8,8,freed+size);
    U cache=read_at(h,K(808d4e0),zone+0x40,8)+delta;
    U used=read_at(h,K(808d4e8),cache+6,2);
    if(used+1>=read_at(h,K(808d4f4),K(79d67b8),2))boundary(h,K(808d540));
    U slots=read_at(h,K(808d500),cache+0x10,8);
    used=read_at(h,K(808d504),cache+6,2);
    write_at(h,K(808d50c),cache+6,2,used+1);
    write_at(h,K(808d510),slots+8*used,8,entry);
    depth=read_at(h,K(808d514),thread+0x1a8,4);
    if(!depth)boundary(h,K(808d560));
    write_at(h,K(808d520),thread+0x1a8,4,depth-1);
    if(depth==1){
        cpu=read_at(h,K(808d528),thread+0x1a0,8);
        if(read_at(h,K(808d52c),cpu+0x44,1)&4)boundary(h,K(808d564));
    }
}

static void unlink_name(Host *h,U entry,U bucket){
    U next=read_at(h,K(818a290),entry,8),prev;
    if(next){
        if(read_at(h,K(818a298),next+8,8)!=entry)boundary(h,K(818a344));
        prev=read_at(h,K(818a2a4),entry+8,8);
        if(read_at(h,K(818a2a8),prev,8)!=entry)boundary(h,K(818a324));
        write_at(h,K(818a2b4),next+8,8,prev);
        next=read_at(h,K(818a2b8),entry,8);
        prev=read_at(h,K(818a2b8),entry+8,8);
    }else{
        prev=read_at(h,K(818a2c0),entry+8,8);
        if(read_at(h,K(818a2c4),prev,8)!=entry)boundary(h,K(818a324));
    }
    write_at(h,K(818a2d4),prev,8,next);
    if(!read_at(h,K(818a2d8),bucket,8)){
        U count=read_at(h,K(818a2f8),K(abec7e8),4);
        write_at(h,K(818a2f8),K(abec7e8),4,count-1);
    }
}

static void remove_name(Host *h,U name,U sp){
    vfs_string_state *s=h->state;
    uint32_t hash=0;
    U cursor=name,byte=read_at(h,K(818a110),cursor,1);
    while(byte){
        U index=(hash>>24)^byte;
        hash=(uint32_t)read_at(h,K(818a12c),K(abec3d8)+4*index,4)^(hash<<8);
        byte=read_at(h,K(818a134),++cursor,1);
    }
    *s=(vfs_string_state){.name=name,.length=cursor-name,.hash=hash?hash:1};
    vfs_mount_initialize_result shared;
    vfs_shared_lock_reference(h->bus,K(ab82948),sp-0x60,sp-0x10,K(818a150),7,&shared);
    h->out->reads+=shared.reads;
    h->out->writes+=shared.writes;
    h->out->actions+=shared.actions;
    if(shared.status || !shared.returned){
        h->out->pending=shared.pending;
        stop(h,shared.status?shared.status:4,shared.stop,shared.missing,shared.width);
    }
    U index=s->hash&read_at(h,K(818a158),K(abec7d8),4);
    s->bucket=read_at(h,K(818a168),K(abec7e0),8)+8*index;
    s->mutex=K(ab82998)+16*(index&0x3ff);
    s->thread=current_thread(h,K(818a178),0xd538d095);
    U token=read_at(h,K(818a17c),s->thread+0x4a0,4);
    U depth=read_at(h,K(818a180),s->thread+0x1a8,4);
    write_at(h,K(818a188),s->thread+0x1a8,4,depth+1);
    U old=read_at(h,K(818a194),s->mutex+8,8);
    write_at(h,K(818a194),s->mutex+8,8,old?old:token|0x30000000);
    if(old)boundary(h,K(818a300));
    U entry=s->bucket;
    while((entry=read_at(h,K(818a1a8),entry,8))){
        if(read_at(h,K(818a1b0),entry+0x10,8)!=name)continue;
        U refs=read_at(h,K(818a1bc),entry+0x1c,4);
        write_at(h,K(818a1c4),entry+0x1c,4,refs-1);
        if(refs==1){
            unlink_name(h,entry,s->bucket);
            s->entry=entry;
        }
        break;
    }
    release_bucket(h,1);
    if(s->entry){
        if(!read_at(h,K(818a208),K(7a67c64),4))boundary(h,K(818a224));
        put_name_slot(h,read_at(h,K(818a214),K(7a66f20),8),s->entry);
    }
}

/* vnode_update_identity(vp, NULL, NULL, 0, 0, 0x1B) in vclean. */
static void purge_identity(Host *h,U vp,U sp){
    (void)read_at(h,K(81893c0),vp+0x54,4);
    U name=read_at(h,K(81894c0),vp+0xb8,8);
    upl_object_lock_result lock;
    upl_object_lock_reference(h->bus,K(802dc10),K(abec3c8),K(81894a0),
                              UPL_LOCK_SERIAL_SINGLE_PE,NULL,NULL,&lock);
    h->out->reads+=lock.reads;
    h->out->writes+=lock.writes;
    h->out->actions+=lock.actions;
    if(lock.status || !lock.returned){
        h->out->pending=lock.pending;
        stop(h,lock.status?lock.status:4,lock.stop,lock.missing,lock.width);
    }
    if(read_at(h,K(8189510),vp+0xc0,8))boundary(h,K(8189518));
    if(read_at(h,K(8189540),vp+0x40,8))boundary(h,K(8189538));
    if(read_at(h,K(8189554),vp+0x30,8))boundary(h,K(818954c));
    if(read_at(h,K(8189560),vp+0x98,8))boundary(h,K(8189568));
    write_at(h,K(81895a8),vp+0x98,8,0);
    write_at(h,K(81895a8),vp+0xa0,8,0);
    if(name){
        name=read_at(h,K(81894ac),vp+0xb8,8);
        write_at(h,K(81894b0),vp+0xb8,8,0);
    }
    if(read_at(h,K(81895c8),vp+0xc0,8))boundary(h,K(81895d0));
    release_rw(h,K(abec3c8),K(8189660));
    if(name)remove_name(h,name,sp-0xb0);
    h->out->stop=K(819fd6c);
}

int vfs_string_cache_reference(const mapper_bus *bus,U entry,const U x[31],
    U sp,unsigned profile,vfs_string_state *state,vfs_string_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.state=state,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!state || !x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    switch(entry){
    case K(819fd4c):
        if((uint32_t)x[0])boundary(&h,K(819fe7c));
        purge_identity(&h,x[20],sp);
        break;
    case K(87303b4):
        startup_lock(&h,x[0]);
        out->stop=x[30];
        out->returned=1;
        break;
    case K(818d57c):
        allocate(&h,K(8026c54),K(7aed981),0x4000,4,K(818d598));
        boundary(&h,K(818d598));
    case K(818d598):
        publish_table(&h,x[0]);
        break;
    case K(8189944):
        lookup(&h,x,sp);
        break;
    case K(8189cc8):
        allocate_name(&h,x[0]);
        break;
    case K(8189cfc):
        insert(&h,x[0]);
        break;
    case K(81a4730):
        publish_name(&h,x);
        break;
    default:
        boundary(&h,entry);
    }
    return 0;
}
