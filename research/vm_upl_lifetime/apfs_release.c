/* Ordinary APFS release -> IOFree/kfree, bound to the 21G93 KC words. */
#include "apfs_release.h"
#include "context_free.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ZBASE K(ab60f40)
typedef struct {
    const mapper_bus *bus;
    const upl_context_free_cpu *cpu;
    apfs_release_result *out;
    jmp_buf escape;
} H;
static _Noreturn void stop(H*h,unsigned s,U pc,U a,U n){
    h->out->status=s;h->out->stop=pc;h->out->missing=a;h->out->width=n;
    longjmp(h->escape,1);
}
static _Noreturn void boundary(H*h,U pc){stop(h,4,pc,pc,0);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;
    if(!h->bus||!h->bus->read||!h->bus->read(h->bus->opaque,pc,a,n,&v))
        stop(h,1,pc,a,n);
    h->out->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H*h,U pc,U a,unsigned n,U v){
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->bus||!h->bus->write||!h->bus->write(h->bus->opaque,pc,a,n,v))
        stop(h,2,pc,a,n);
    h->out->writes++;
}
static void add(H*h,U pc,U a,U delta){U v=rd(h,pc,a,8);wr(h,pc,a,8,v+delta);}
static void pending(H*h,U pc,U target,U ret,U mask,U a0,U a1,U a2,U a3){
    h->out->pending=(service_table_call){.pc=pc,.target=target,
        .return_pc=ret,.defined_argument_mask=mask,.arguments={a0,a1,a2,a3}};
}
static _Noreturn void unknown(H*h,U pc,U target,U ret,U mask,U a0,U a1,U a2,U a3){
    pending(h,pc,target,ret,mask,a0,a1,a2,a3);boundary(h,target);
}
static void merge(H*h,const upl_context_free_result*r){
    h->out->reads+=r->reads;h->out->writes+=r->writes;h->out->actions+=r->actions;
    if(r->status||!r->returned){
        if(r->pending.target)h->out->pending=r->pending;
        stop(h,r->status?r->status:4,r->stop,r->missing,r->width);
    }
    memset(&h->out->pending,0,sizeof(h->out->pending));
}

/* 808C2DC returns the owning zone and the allocation offset. Its output
 * slots are private kfree stack locals, while metadata offset clears are
 * persistent. Keep the full normal slab lookup, including split slabs. */
static U slab(H*h,U p,U*zone,U*offset){
    U low=rd(h,K(808c2ec),K(79d3ab0),8);
    U high=rd(h,K(808c2ec),K(79d3ab8),8);
    *offset=0;*zone=0;
    if(p+8>high||low>p||p+8<low)return 0;
    U table=rd(h,K(808c320),K(79d3b18),8);
    U meta=table+((p>>14)&UINT32_MAX)*16;
    U flags=rd(h,K(808c328),meta,2);
    *zone=ZBASE+(flags&0x3ff)*0xc0;
    U size=rd(h,K(808c340),*zone+0x34,2);
    if((flags&0x400)&&(((size+p)^p)>=0x4000)){
        U next=rd(h,K(808c35c),meta+0x10,2);
        if((next&0xf000)==0xb000){
            *offset=rd(h,K(808c36c),meta+0x12,2);
            wr(h,K(808c3d0),meta+0x12,2,0);
            return size;
        }
        if(size>0x4000){
            U pages;
            if((flags&0xf000)==0xe000)pages=rd(h,K(808c39c),meta+3,1);
            else pages=rd(h,K(808c3a4),*zone+0x38,2);
            U following=meta+(pages<<4);
            /* SBFIZ #10,#36, then clear the low 14 bits. */
            U page_end=(U)((int64_t)((following-table)<<28)>>18)&~UINT64_C(0x3fff);
            if(size+p>=page_end){
                *offset=rd(h,K(808c3c8),following+2,2);
                wr(h,K(808c3d0),following+2,2,0);
            }
        }
    }
    return size;
}

static void zero(H*h,U pc,U p,U size){
    pending(h,pc,K(7fc0c00),pc+4,3,p,size,0,0);
    if(size<0x80){
        U words=size>>3;
        for(U i=0;i<words;i++)wr(h,K(7fc0cfc),p+8*i,8,0);
        for(U i=words*8;i<size;i++)wr(h,K(7fc0d10),p+i,1,0);
        memset(&h->out->pending,0,sizeof(h->out->pending));
    }else{
        upl_context_free_result child;
        upl_kernel_bzero_reference_cpu(h->bus,p,size,pc+4,h->cpu,NULL,NULL,&child);
        merge(h,&child);
    }
}
static void zone_return(H*h,U pc,U zone,U stats,U p,U size,U ret){
    U a[4]={zone,stats,p,size};
    upl_context_free_result child;
    pending(h,pc,K(808838c),ret,15,zone,stats,p,size);
    upl_context_free_reference(h->bus,K(808838c),a,ret,NULL,NULL,&child);
    merge(h,&child);
}
static void vnode_cache_return(H*h,const U x[31],U sp){
    zero(h,K(84af0dc),x[0],x[1]);
    zone_return(h,K(84af0f0),x[20],x[21],x[19],x[22],K(84af0f4));
    U guard=rd(h,K(84af0f4),x[29]-0x60,8);
    if(guard!=rd(h,K(84af100),K(ab4d000),8))
        unknown(h,K(84af12c),K(7fc826c),K(84af130),0,0,0,0,0);
    U resume=rd(h,K(84af10c),sp+0x148,8);
    U pager=rd(h,K(84af110),sp+0x138,8);
    if(resume!=K(80aad50))boundary(h,resume);
    U view=rd(h,K(80aad54),K(79d6500),8);
    U zone=rd(h,K(80aad58),view,8);
    U stats=rd(h,K(80aad58),view+8,8);
    U size=rd(h,K(80aad5c),zone+0x34,2);
    zero(h,K(80aad68),pager,size);
    resume=rd(h,K(80aad7c),sp+0x178,8);
    U object=rd(h,K(80aad80),sp+0x168,8);
    zone_return(h,K(80aad8c),zone,stats,pager,size,resume);
    if(resume!=K(80ebd38))boundary(h,resume);
    unknown(h,K(80ebd3c),K(80e7f84),K(80ebd40),1,object,0,0,0);
}
static void kfree(H*h,U heap,U p,U requested,U ret){
    if(!p)return;
    if((requested>>35)>=9)
        unknown(h,K(80272dc),K(872fcd8),K(80272e0),3,p,requested,0,0);
    if(requested>0x8000){
        U map=rd(h,K(8027250),K(7ad2798),8);
        pending(h,K(8027264),K(80ca33c),K(8027268),31,map,p,requested,0x6000000);
        h->out->pending.arguments[4]=UINT64_C(0x100000000);
        boundary(h,K(80ca33c));
    }
    U zone,offset;
    U size=slab(h,p,&zone,&offset);
    if(!size||offset+requested>size)
        unknown(h,K(80272ec),K(872fd08),K(80272f0),15,zone,p,offset,requested);
    p-=offset;
    U delta=zone-ZBASE;
    if((delta>>7)>=0x40b)
        unknown(h,K(80273f8),K(87326d0),K(80273fc),1,zone,0,0,0);
    U index=((delta*UINT64_C(0x1555556))>>30)&UINT64_C(0x3fffffffc);
    U stats=0;
    if(heap&1){
        U view=heap&~UINT64_C(1);
        U flags=rd(h,K(8027364),view+0x48,4);
        heap=(flags&0x8000)?K(7a93b10):K(79d6988);
        if(flags&8)heap=K(7ad5e60);
        stats=rd(h,K(8027378),view+8,8);
    }
    if(!stats)stats=rd(h,K(8027380),heap,8);
    U security=rd(h,K(8027384),K(79d69a8)+index,4);
    U kind=(security>>8)&3;
    U expected=rd(h,heap==K(7ad5e60)?K(80273ac):K(8027390),heap+0x10,1);
    if((heap==K(7ad5e60)&&kind!=expected)||
       (heap!=K(7ad5e60)&&kind!=1&&kind!=expected))
        unknown(h,K(802740c),K(872fd90),K(8027410),15,heap,p,requested,zone);
    zero(h,K(80273c4),p,size);
    if(!stats)stats=rd(h,K(80273cc),zone+8,8);
    zone_return(h,K(80273f0),zone,stats,p,size,ret);
}
static void scratch(H*h,U p,U size){
    if(!p)return;
    pending(h,K(85ed53c),K(80271b4),K(85ed540),7,K(7ad5e60),p,size,0);
    kfree(h,K(7ad5e60),p,size,K(85ed540));
    memset(&h->out->pending,0,sizeof(h->out->pending));
    add(h,K(85ed54c),K(aba38a8),0-size);
}
/* lck_grp_decr: the ordinary APFS groups are permanent. Preserve the
 * counter write before stopping on a dynamic group's release path. */
static void destroy_group(H*h,U group,U member){
    if(member){
        U n=rd(h,K(802b80c),member,4);
        wr(h,K(802b80c),member,4,n-1);
    }
    if(rd(h,K(802b810),group+4,4)&0x80000000)boundary(h,K(802b818));
}
static void destroy_rw(H*h,U pc,U lock,U group){
    pending(h,pc,K(802d490),pc+4,3,lock,group,0,0);
    U tag=rd(h,K(802d4a0),lock,4);
    if((tag>>24)!=0x33)boundary(h,K(802d500));
    U state=rd(h,K(802d4b8),lock+8,4);
    if(state==0xdddddead)boundary(h,K(802d500));
    if((state&0xcffff)||rd(h,K(802d4d0),lock+12,4))boundary(h,K(802d520));
    wr(h,K(802d4dc),lock,4,tag&0xffffff);
    wr(h,K(802d4e0),lock+8,4,0xdddddead);
    destroy_group(h,group,group+0x14);
    memset(&h->out->pending,0,sizeof(h->out->pending));
}
static void destroy_mutex(H*h,U pc,U lock,U group){
    pending(h,pc,K(802bc84),pc+4,3,lock,group,0,0);
    U tag=rd(h,K(802bca0),lock,4),low=tag&0xffffff;
    if(low&&(tag&0xff000000)==0x22000000)boundary(h,K(802bd18));
    if((tag&0xff000000)!=0x22000000||
       rd(h,K(802bcc4),lock+8,4)||rd(h,K(802bccc),lock+14,2)||
       rd(h,K(802bcd4),lock+12,2))boundary(h,K(802bd14));
    wr(h,K(802bcdc),lock,4,low);
    U poison=rd(h,K(802bce4),K(700da08),8);
    wr(h,K(802bce8),lock+4,8,poison);
    destroy_group(h,group,group+0x10);
    memset(&h->out->pending,0,sizeof(h->out->pending));
}
static void empty_xfields(H*h,U p){
    pending(h,K(a79dbd4),K(a816758),K(a79dbd8),1,p,0,0,0);
    if(rd(h,K(a81676c),p+8,8))boundary(h,K(a81677c));
    if(rd(h,K(a816798),p+0x10,8))boundary(h,K(a8167a0));
    wr(h,K(a8167b4),p,8,0);
    wr(h,K(a8167b4),p+8,8,0);
    wr(h,K(a8167b8),p+0x10,8,0);
    memset(&h->out->pending,0,sizeof(h->out->pending));
}
static void fsnode(H*h,U p){
    if((rd(h,K(a79db9c),p+0x88,2)&0xf000)==0xa000)
        boundary(h,K(a79dbac));
    empty_xfields(h,p+0x148);
    if(rd(h,K(a79dbd8),p+0x9d,1)&0x10){
        U group=rd(h,K(a79dbe8),K(ae14cf0),8);
        destroy_rw(h,K(a79dbec),p+0x180,group);
        group=rd(h,K(a79dbf8),K(ae14ce8),8);
        destroy_mutex(h,K(a79dbfc),p+0x198,group);
        group=rd(h,K(a79dc04),K(ae14cf0),8);
        destroy_rw(h,K(a79dc08),p+0x170,group);
        group=rd(h,K(a79dc10),K(ae14cf0),8);
        destroy_rw(h,K(a79dc14),p+0xa0,group);
        U flags=rd(h,K(a79dc18),p+0x98,8);
        wr(h,K(a79dc20),p+0x98,8,flags&~UINT64_C(0x100000000000));
    }
    U aux=rd(h,K(a79dc24),p+0xb0,8);
    if(aux)unknown(h,K(a79dc2c),K(81e9058),K(a79dc30),1,aux,0,0,0);
    U zone=rd(h,K(a79dc3c),K(ae14d20),8);
    unknown(h,K(a79dc44),K(808d358),K(a79dc48),3,zone,p,0,0);
}
static void record(H*h,U p,U ret){
    if(!p)return;
    U type=rd(h,K(a79dad4),p,1);
    if((uint32_t)(type-1)>0x12)boundary(h,K(a79de34));
    U branch=rd(h,K(a79daf4),K(a79defc)+(type-1)*4,4);
    U target=K(a79daf8)+(U)(int64_t)(int32_t)branch;
    if(type==3&&target==K(a79db98)){fsnode(h,p);return;}
    if(type!=4||target!=K(a79dc58))boundary(h,target);
    U len=rd(h,K(a79dc5c),p+2,2);
    add(h,K(a79dc6c),K(ae14de0),0-len);
    len=rd(h,K(a79dc70),p+2,2);
    U size=len<0x18?UINT64_C(1)<<63:len;
    /* 85ED578 ORs the type descriptor's low bit and tail branches. */
    pending(h,K(85ed580),K(80271b4),ret,7,K(7f70b70)|1,p,size,0);
    kfree(h,K(7f70b70)|1,p,size,ret);
    memset(&h->out->pending,0,sizeof(h->out->pending));
}
/* Typed temporary-gate free. The allocation and release descriptors are
 * distinct views of the same zone/stats; read the release view itself.
 * The wrapper checks the view even when the pointer is null. */
static void gate(H*h,U view,U p,U ret){
    U zone=rd(h,K(85eced4),view,8);
    if(zone){
        U a[4]={view,p,0,0};upl_context_free_result child;
        pending(h,K(85ecedc),K(808d6a0),ret,3,view,p,0,0);
        upl_context_free_reference_cpu(h->bus,K(808d6a0),a,ret,h->cpu,
            NULL,NULL,&child);
        merge(h,&child);
    }else{
        U size=rd(h,K(85ecee0),view+0x2c,4)&UINT64_C(0xffffff);
        pending(h,K(85ecef0),K(80271b4),ret,7,K(7a93b10),p,size,0);
        kfree(h,K(7a93b10),p,size,ret);
        memset(&h->out->pending,0,sizeof(h->out->pending));
    }
}
int apfs_release_reference(const mapper_bus*bus,U entry,const U x[31],U sp,
    unsigned profile,const upl_context_free_cpu*cpu,apfs_release_result*out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));H h={.bus=bus,.cpu=cpu,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(!x)boundary(&h,entry);
    U ret=x[30];
    if(entry==K(7fc0c00)&&ret==K(84af0e0)){
        vnode_cache_return(&h,x,sp);
    }else if(entry==K(80e7ed8)){
        U view=rd(&h,K(80e7edc),K(79d68a0),8);
        U zone=rd(&h,K(80e7ee0),view,8);
        U stats=rd(&h,K(80e7ee0),view+8,8);
        U size=rd(&h,K(80e7ee4),zone+0x34,2);
        zero(&h,K(80e7ef0),x[19],size);
        zone_return(&h,K(80e7f18),zone,stats,x[19],size,ret);
    }else if(entry==K(a79e73c)){
        add(&h,K(a79e750),K(ae14de0),0-x[23]-25);
        kfree(&h,K(7f70f80)|1,x[27],x[24],K(a79e768));
        out->value=x[0];
        ret=(uint32_t)x[0]?K(a79e794):K(a79e76c);
    }else if(entry==K(a70980c)){
        U rec=x[24],p=rd(&h,K(a709810),sp+0x78,8);
        if(p){
            add(&h,K(a709824),K(ae14de0),0-UINT64_C(1024));
            scratch(&h,p,1024);
        }
        record(&h,rec,K(a709840));ret=K(a709840);
    }else if(entry==K(a709834)){
        record(&h,x[27],K(a709840));ret=K(a709840);
    }else if(entry==K(a79dab8))record(&h,x[0],ret);
    else if(entry==K(85eced0))gate(&h,x[0],x[1],ret);
    else if(entry==K(85ed510))scratch(&h,x[0],x[1]);
    else if(entry==K(85ed578))kfree(&h,x[0]|1,x[1],x[2],ret);
    else if(entry==K(80271b4))kfree(&h,x[0],x[1],x[2],ret);
    else boundary(&h,entry);
    out->stop=ret;out->returned=1;return 0;
}
