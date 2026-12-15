/* APFS xattr query workspace and tree selection, 21G93. */
#include "apfs_query.h"
#include "apfs_string.h"
#include "mount_initialize.h"
#include "object_unlock.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <stdatomic.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
enum { KEY_CAPACITY=0x340, VALUE_CAPACITY=0xee0, WORK_BYTES=KEY_CAPACITY+VALUE_CAPACITY };

typedef struct {
    const mapper_bus *bus;
    apfs_query_result *out;
    jmp_buf escape;
} Host;

static _Noreturn void stop(Host *h,unsigned status,U pc,U address,U width){
    h->out->status=status;
    h->out->stop=pc;
    h->out->missing=address;
    h->out->width=width;
    longjmp(h->escape,1);
}

static _Noreturn void boundary(Host *h,U pc){
    stop(h,4,pc,pc,0);
}

static U read_at(void *host,U pc,U address,unsigned width){
    Host *h=host;
    U value=0;
    if(!h->bus || !h->bus->read ||
       !h->bus->read(h->bus->opaque,pc,address,width,&value))
        stop(h,1,pc,address,width);
    h->out->reads++;
    return width==8?value:value&((UINT64_C(1)<<(8*width))-1);
}

static void write_at(Host *h,U pc,U address,unsigned width,U value){
    if(width<8)value&=(UINT64_C(1)<<(8*width))-1;
    if(!h->bus || !h->bus->write ||
       !h->bus->write(h->bus->opaque,pc,address,width,value))
        stop(h,2,pc,address,width);
    h->out->writes++;
}

static void allocate_zone(Host *h,U handle,U return_pc){
    U args[4]={0};
    args[0]=read_at(h,K(808de24),handle,8);
    args[1]=read_at(h,K(808de24),handle+8,8);
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->bus,K(8088eb0),args,return_pc,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        U missing=child.status==4 && !child.missing ? child.stop : child.missing;
        stop(h,child.status?child.status:4,child.stop,missing,child.width);
    }
    h->out->value=child.value;
    h->out->stop=return_pc;
}

static void copy_small(Host *h,U dest,U src,U length){
    if(dest-src<length)boundary(h,K(7fc0b2c));
    if(length>=64)boundary(h,K(7fc0a74));
    for(U i=0;i<length;){
        unsigned n=length-i>=8?8:1;
        U bytes=read_at(h,n==8?K(7fc0af8):K(7fc0b10),src+i,n);
        write_at(h,n==8?K(7fc0afc):K(7fc0b14),dest+i,n,bytes);
        i+=n;
    }
}

static void pack_key(Host *h,U key,U work,U lengths){
    U id=read_at(h,K(a79eb8c),key+8,8);
    U type=read_at(h,K(a79eb90),key,1);
    U tag=type>15?14:type;
    write_at(h,K(a79ebac),work,8,(tag<<60)|(id&UINT64_C(0x0fffffffffffffff)));
    if(type>=16)boundary(h,K(a79ebb8));
    if(!type)boundary(h,K(a79ecb0));
    int32_t offset=(int32_t)read_at(h,K(a79eca0),K(a79ee40)+4*(type-1),4);
    U target=K(a79eca4)+(U)(int64_t)offset;
    if(type!=4 || target!=K(a79ece4))boundary(h,target);
    U length=read_at(h,K(a79ece8),key+0x14,2);
    write_at(h,K(a79ecec),work+8,2,length);
    copy_small(h,work+10,key+24,length);
    length=read_at(h,K(a79ecfc),key+0x14,2)+10;
    write_at(h,K(a79edf0),lengths,4,length);
    h->out->value=length;
}

static void prepare_query(Host *h,const U x[31],U sp,const upl_context_free_cpu *cpu){
    U work=x[0];
    if(!work){
        U errors=read_at(h,K(a79e880),K(ae14d50),4);
        write_at(h,K(a79e880),K(ae14d50),4,errors+1);
        write_at(h,K(a79e88c),K(ae14d58),8,WORK_BYTES);
        h->out->value=12;
        h->out->stop=K(a79e73c);
        h->out->returned=1;
        return;
    }
    upl_context_free_result clear;
    upl_kernel_bzero_reference_cpu(h->bus,work,WORK_BYTES,K(a79e820),cpu,NULL,NULL,&clear);
    h->out->reads+=clear.reads;
    h->out->writes+=clear.writes;
    h->out->actions+=clear.actions;
    if(clear.status || !clear.returned)
        stop(h,clear.status?clear.status:4,clear.stop,clear.missing,clear.width);
    U account=read_at(h,K(a79e828),K(ae14de0),8);
    write_at(h,K(a79e828),K(ae14de0),8,account+WORK_BYTES);
    write_at(h,K(a79e834),sp+0x18,4,KEY_CAPACITY);
    write_at(h,K(a79e834),sp+0x1c,4,VALUE_CAPACITY);
    pack_key(h,x[24],work,sp+0x18);
    write_at(h,K(a79e84c),sp+0x10,8,0);
    h->out->stop=K(a79ee8c);
}

/* A7F57BC passes mode 8 to 80280F4. The serialized shared path
 * increments the high 24-bit reference count and leaves owner bits alone. */
static void retain_tree(Host *h,U tree){
    U state=read_at(h,K(a7f57f4),tree+0x18,8);
    U word=read_at(h,K(8028110),state,8);
    if(word==UINT64_MAX)boundary(h,K(8028220));
    if((word&UINT64_C(0x5000000000))==UINT64_C(0x5000000000))boundary(h,K(8028240));
    U thread=0;
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,K(8028128),
                                         UINT64_C(0xd538d089),&thread))
        stop(h,3,K(8028128),UINT64_C(0xd538d089),0);
    h->out->actions++;
    (void)read_at(h,K(802812c),thread+0x4a0,4);
    word=read_at(h,K(8028138),state,8);
    for(;;){
        if((word&0xfffff) && !(word&(UINT64_C(1)<<39)))boundary(h,K(802819c));
        if(word>=UINT64_C(0xffffff0000000000))boundary(h,K(8028260));
        U observed=read_at(h,K(80281c8),state,8);
        if(word==observed){
            write_at(h,K(80281c8),state,8,word+(UINT64_C(1)<<40));
            return;
        }
        word=observed;
    }
}

static void cached_tree(Host *h,U volume,uint32_t index,U secondary,U xid,U slot){
    index--;
    if(index>7)boundary(h,K(a79ef38));
    int32_t jump=(int32_t)read_at(h,K(a79eedc),K(a79f51c)+4*index,4);
    U target=K(a79eee0)+(U)(int64_t)jump;
    if(target!=K(a79f1c0))boundary(h,target);
    U tree=read_at(h,K(a79f1c4),volume+0x20b0,8);
    U current=read_at(h,K(a79f1c8),volume+0xf8,8);
    if(current!=xid || !tree){
        (void)read_at(h,K(a7cc660),K(7f64ef8),8);
        boundary(h,K(a7cc664));
    }
    retain_tree(h,tree);
    if(secondary)boundary(h,K(a79f234));
    write_at(h,K(a79f26c),slot,8,tree);
}

static void select_tree(Host *h,const U x[31],U sp){
    cached_tree(h,x[0],(uint32_t)x[1],x[2],x[3],x[4]);
    h->out->value=read_at(h,K(a79e89c),sp+0x10,8);
    h->out->stop=K(a79e8a0);
}

/* The ordinary inode iterator has its own query frame and uses the same
 * volume tree selector as the named-stream lookup. */
static void inode_request(Host *h,const U x[31],U caller){
    U volume=x[0], id=x[1], frame=caller-0xb0, iter=frame-0x2a0;
    U oid=id&UINT64_C(0x0fffffffffffffff);
    U hint=x[2]?x[2]:frame+0x58;
    for(unsigned i=0;i<3;i++){
        write_at(h,K(a79d77c)+4*i,frame+0x70+16*i,8,x[24-2*i]);
        write_at(h,K(a79d77c)+4*i,frame+0x78+16*i,8,x[23-2*i]);
    }
    write_at(h,K(a79d788),frame+0xa0,8,x[29]);
    write_at(h,K(a79d788),frame+0xa8,8,x[30]);
    write_at(h,K(a79d79c),frame+0x58,8,0);
    write_at(h,K(a79d79c),frame+0x60,8,0);
    if(x[3])write_at(h,K(a79d7b0),x[3],4,0);
    write_at(h,K(a79d7b8),frame+0x68,8,oid);
    write_at(h,K(a79d7bc),frame+0x38,8,volume);
    write_at(h,K(a79d7bc),frame+0x40,8,0);
    write_at(h,K(a79d7c0),frame+0x48,8,id);
    write_at(h,K(a79d7c0),frame+0x50,8,0);
    write_at(h,K(a79d7c8),frame+8,4,0x200);
    write_at(h,K(a79d7cc),frame,8,hint);
    U guard=read_at(h,K(a79df80),K(7f64ef8),8);
    write_at(h,K(a79df88),iter+0x228,8,read_at(h,K(a79df84),guard,8));
    write_at(h,K(a79df8c),iter+0x60,8,volume);
    write_at(h,K(a79df8c),iter+0x68,8,K(a7a0c78));
    U key=read_at(h,K(a79df90),frame+0x68,8);
    write_at(h,K(a79df98),iter+0x70,8,frame+0x38);
    write_at(h,K(a79df9c),iter+0x78,8,key);
    write_at(h,K(a79df9c),iter+0x80,8,0);
    write_at(h,K(a79dfb0),iter+0x80,1,0);
    write_at(h,K(a79dfb4),iter+0x58,8,0);
    if(!key)write_at(h,K(a79dfcc),iter+0x81,1,1);
    U mask=UINT64_C(0x0fffffffffff0000);
    uint32_t index=(key==2 || (key&mask)==mask)?4:1;
    U xid=read_at(h,K(a79dfec),volume+0xf8,8);
    cached_tree(h,volume,index,0,xid,iter+0x58);
    U flags=read_at(h,K(a79e000),frame+8,4);
    if(flags!=0x200)boundary(h,K(a79e004));
    (void)read_at(h,K(a79e040),frame,8);
    U tree=read_at(h,K(a79e048),iter+0x58,8);
    (void)read_at(h,K(a79e04c),volume+0xf8,8);
    uint32_t size=(uint32_t)read_at(h,K(a79e074),tree+0xe8,4);
    if(!size){
        uint32_t bytes=(uint32_t)read_at(h,K(a79e07c),tree+0xe4,4);
        size=((bytes-0xa0u)>>2)-0x48u;
    }
    write_at(h,K(a79e08c),iter+0x50,8,tree);
    write_at(h,K(a79e090),iter+0x1a0,8,0);
    write_at(h,K(a79e094),iter+0xa0,4,0);
    h->out->pending=(service_table_call){.pc=K(a79e0a0),.target=K(85ed4c4),
        .return_pc=K(a79e0a4),.arguments={size},.defined_argument_mask=1};
    boundary(h,K(85ed4c4));
}

/* Generic query -> read-locked root -> variable-length leaf search. */
static void lock_root(Host *h,U tree,U sp){
    vfs_mount_initialize_result child;
    vfs_shared_lock_reference(h->bus,tree+0xb0,sp,sp+0x110,K(a7e11a4),7,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    retain_tree(h,tree);
}

static void begin_search(Host *h,U search,U root,U xid,U key,U length,
                         U mode,U options,U hint,U root_out){
    write_at(h,K(a7e108c),search+0x2c,4,options);
    write_at(h,K(a7e1094),search+0x3c,4,length);
    write_at(h,K(a7e1098),search+0x30,8,key);
    write_at(h,K(a7e109c),search+0x20,8,xid);
    U guard=read_at(h,K(a7e10a8),K(7f64ef8),8);
    write_at(h,K(a7e10b0),search+0xb0,8,read_at(h,K(a7e10ac),guard,8));
    write_at(h,K(a7e10b8),search+0x40,8,0);
    write_at(h,K(a7e10b8),search+0x48,8,0);
    if(hint && read_at(h,K(a7e10d0),hint,8))boundary(h,K(a7e10d8));
    write_at(h,K(a7e1174),search+0x10,8,root_out);
    options=read_at(h,K(a7e1178),search+0x2c,4);
    write_at(h,K(a7e1180),search+0x18,4,mode);
    write_at(h,K(a7e1180),search+0x1c,4,options&0x80);
    write_at(h,K(a7e1190),search+0xc,4,(uint32_t)mode-3);
    lock_root(h,root,search);
    write_at(h,K(a7e11b4),search+0x40,4,0);
    U node=read_at(h,K(a7e11bc),root+0xc0,8);
    if(!(read_at(h,K(a7e11c0),node+0x20,2)&2))boundary(h,K(a7e11c8));
    (void)read_at(h,K(a7e1398),search+0x30,8);
    h->out->value=read_at(h,K(a7e139c),search+0x3c,4);
    h->out->stop=K(a7d9c88);
}

static void descend(Host *h,const U x[31],U sp){
    U root=x[26];
    write_at(h,K(a79e8a0),sp+8,8,x[23]);
    write_at(h,K(a79e8a4),sp,4,0);
    if(!read_at(h,K(a7e0f68),root+0x100,8))boundary(h,K(a7e103c));
    U fixed=read_at(h,K(a7e0f8c),root+0xe8,4);
    if(fixed && read_at(h,K(a7e0f94),sp+0x18,4)!=fixed)boundary(h,K(a7e103c));
    fixed=read_at(h,K(a7e0fa0),root+0xec,4);
    if(fixed && read_at(h,K(a7e0fa8),sp+0x1c,4)!=fixed)boundary(h,K(a7e103c));
    U hint=read_at(h,K(a7e0fb4),sp+8,8);
    U options=read_at(h,K(a7e0fb8),sp,4);
    U length=read_at(h,K(a7e0fbc),sp+0x18,4);
    U lookup=sp-0x80;
    write_at(h,K(a7e0fc4),lookup,8,lookup+0x14);
    begin_search(h,lookup-0x120,root,x[22],x[21],length,0,options,hint,lookup+0x18);
}

static void inode_descend(Host *h,const U x[31],U sp){
    if(!x[0])boundary(h,K(a79e2cc));
    U charge=read_at(h,K(a79e0b4),K(ae14de0),8);
    write_at(h,K(a79e0b4),K(ae14de0),8,charge+x[25]);
    U tree=read_at(h,K(a79e0c0),sp+0x50,8);
    if(x[28])boundary(h,K(a7e1ba8));
    write_at(h,K(a7e1bec),sp-0x60,8,sp+0xa0);
    begin_search(h,sp-0x180,tree,x[22],x[24],x[23],3,0,x[27],sp+0x1a0);
}

static U leaf_key(Host *h,U tree,uint32_t index,U *length){
    U node=read_at(h,K(a7d842c),tree+0xc0,8);
    if(index>=read_at(h,K(a7d8430),node+0x24,4))boundary(h,K(a7d8474));
    U flags=read_at(h,K(a7d8444),node+0x20,2);
    U toc=read_at(h,K(a7d8448),tree+0xc8,8);
    U item=toc+(U)index*((flags&4)?4:8);
    U offset=read_at(h,K(a7d845c),item,2);
    if(flags&4)*length=read_at(h,K(a7d847c),tree+0xe8,4)&0xffff;
    else *length=read_at(h,K(a7d846c),item+2,2);
    node=read_at(h,K(a7d84d0),tree+0xc0,8);
    U end=read_at(h,K(a7d84d4),node+0x2c,2);
    if(end<=offset)boundary(h,K(a7d8504));
    U rounded=(*length+7)&~UINT64_C(7);
    if(read_at(h,K(a7d84e8),tree+0xe0,1)&0x40)rounded=*length;
    if(rounded>end-offset)boundary(h,K(a7d84fc));
    return read_at(h,K(a7d8498),tree+0xd0,8)+offset;
}

static void check_key(Host *h,U key,U size){
    U tag=read_at(h,K(a7a0354),key,8)>>60;
    int32_t jump=(int32_t)read_at(h,K(a7a036c),K(a7a05f4)+tag*4,4);
    U target=K(a7a0370)+(U)(int64_t)jump;
    if(target==K(a7a037c))return;
    if(target==K(a7a03c4)){
        if(size<8)boundary(h,K(a7a05e4));
        return;
    }
    if(target!=K(a7a03e0))boundary(h,target);
    if(size<10 || read_at(h,K(a7a03ec),key+8,2)>size-10)boundary(h,K(a7a05e4));
}

static int compare_names(Host *h,U context,U a,U na,U b,U nb){
    if(read_at(h,K(a7a3c58),context+0x24,2)!=13)boundary(h,K(a7a3cbc));
    if(na<8 || nb<8)boundary(h,K(a7a3cc0));
    check_key(h,a,na);
    check_key(h,b,nb);
    U key_a=read_at(h,K(a7a3cd8),a,8),key_b=read_at(h,K(a7a3ce0),b,8);
    U left=key_a&UINT64_C(0x0fffffffffffffff);
    U right=key_b&UINT64_C(0x0fffffffffffffff);
    if(left!=right)return left<right?-1:1;
    U type_a=key_a>>60,type_b=key_b>>60;
    if(type_a!=type_b)return type_a<type_b?-1:1;
    if(type_a<4)return 0;
    if(type_a!=4)boundary(h,K(a7a3d40));
    int32_t jump=(int32_t)read_at(h,K(a7a3d40),K(a7a3f54),4);
    U target=K(a7a3d44)+(U)(int64_t)jump;
    if(target!=K(a7a3d50))boundary(h,target);
    U la=read_at(h,K(a7a3d5c),a+8,2);
    U lb=read_at(h,K(a7a3d60),b+8,2);
    U common=la<lb?la:lb;
    for(U i=0;i+1<common;i++){
        int av=(int)read_at(h,K(a7a3f94),a+10+i,1);
        int bv=(int)read_at(h,K(a7a3f98),b+10+i,1);
        if(av!=bv)return av-bv;
        if(!av)break;
    }
    return (la>lb)-(la<lb);
}

static void search_leaf(Host *h,const U x[31]){
    U tree=x[0];
    U context=read_at(h,K(a7d9cc0),tree+8,8);
    if(!context){
        U owner=read_at(h,K(a7d9cc8),tree,8);
        context=read_at(h,K(a7d9ccc),owner+0x180,8);
    }
    U node=read_at(h,K(a7d9cd4),tree+0xc0,8);
    uint32_t count=(uint32_t)read_at(h,K(a7d9cd8),node+0x24,4);
    if(read_at(h,K(a7d9ce8),tree+0xe0,1)&1)boundary(h,K(a7d9d70));
    int32_t low=0,high=(int32_t)(count-1);
    unsigned found=0;
    while(low<=high){
        int32_t mid=(int32_t)((uint32_t)low+(uint32_t)high)/2;
        if(mid<0)boundary(h,K(a7d84b0));
        U length=0;
        U key=leaf_key(h,tree,(uint32_t)mid,&length);
        U compare=read_at(h,K(a7d9d20),tree+0x100,8);
        if(compare!=K(a7a3c40))boundary(h,K(a7d9d40));
        int order=compare_names(h,context,x[1],(uint32_t)x[2],key,length);
        if(!order){
            found=1;
            low=mid;
            break;
        }
        if(order<0)high=mid-1;
        else low=mid+1;
    }
    write_at(h,K(a7d9e24),x[3],4,(uint32_t)low);
    write_at(h,K(a7d9e3c),x[4],4,found);
    h->out->returned=1;
    h->out->stop=x[30];
}

/* Values grow back from the end of the node, excluding the root footer. */
static U leaf_value(Host *h,U tree,uint32_t index,U *length){
    U node=read_at(h,K(a7d7464),tree+0xc0,8);
    if(index>=read_at(h,K(a7d7468),node+0x24,4))boundary(h,K(a7d74e0));
    U flags=read_at(h,K(a7d747c),node+0x20,2);
    U toc=read_at(h,K(a7d7480),tree+0xc8,8);
    if(flags&4)boundary(h,K(a7d749c));
    U offset=read_at(h,K(a7d749c),toc+8*(U)index+4,2);
    node=read_at(h,K(a7d7528),tree+0xc0,8);
    toc=read_at(h,K(a7d7528),tree+0xc8,8);
    flags=read_at(h,K(a7d752c),node+0x20,2);
    if(flags&4)boundary(h,K(a7d7548));
    U item=toc+8*(U)index;
    *length=read_at(h,K(a7d7540),item+6,2);
    if(read_at(h,K(a7d7554),item+4,2)>=0xfffe)boundary(h,K(a7d7604));
    if(!(flags&2))boundary(h,K(a7d7584));
    if(!*length || *length==0xfffe)boundary(h,K(a7d7650));
    uint32_t space=(uint32_t)read_at(h,K(a7d75c0),tree+0x30,4);
    node=read_at(h,K(a7d75c4),tree+0xc0,8);
    space-=(uint32_t)read_at(h,K(a7d75c8),node+0x2a,2);
    space-=(read_at(h,K(a7d75d8),node+0x20,1)&1)?0x60:0x38;
    space-=(uint32_t)read_at(h,K(a7d75e4),node+0x2c,2);
    space-=(uint32_t)read_at(h,K(a7d75e8),node+0x2e,2);
    if(space<offset)boundary(h,K(a7d75fc));
    U rounded=(*length+7)&~UINT64_C(7);
    if(read_at(h,K(a7d7638),tree+0xe0,1)&0x40)rounded=*length;
    if(rounded>offset)boundary(h,K(a7d764c));
    return read_at(h,K(a7d74cc),tree+0xd8,8)-offset;
}

static U publish_leaf(Host *h,const U x[31],U search){
    U mode;
    if((uint32_t)x[0])boundary(h,K(a7e1474));
    if(read_at(h,K(a7e13a8),search+0x40,4)){
        mode=read_at(h,K(a7e13b0),search+0x18,4);
        if(mode==2)boundary(h,K(a7e13bc));
        if(mode==4)boundary(h,K(a7e1414));
    }else{
        mode=read_at(h,K(a7e13d8),search+0x18,4);
        if(mode!=3)boundary(h,K(a7e13dc));
        U next=read_at(h,K(a7e13e0),search+0x44,4);
        if(read_at(h,K(a7e13f4),search+0xc,4)>1)boundary(h,K(a7e143c));
        U node=read_at(h,K(a7e1400),x[21],8);
        if(next>=read_at(h,K(a7e1404),node+0x24,4))boundary(h,K(a7e143c));
    }
    U root_out=read_at(h,K(a7e1570),search+0x10,8);
    if(read_at(h,K(a7e147c),search+0x48,8))boundary(h,K(a7e1484));
    U index_out=read_at(h,K(a7e14b0),search+0x120,8);
    write_at(h,K(a7e14b4),root_out,8,x[26]);
    U idx=read_at(h,K(a7e14b8),search+0x44,4);
    write_at(h,K(a7e14bc),index_out,4,idx);
    U saved=read_at(h,K(a7e14c0),search+0xb0,8);
    U guard=read_at(h,K(a7e14c8),K(7f64ef8),8);
    if(read_at(h,K(a7e14cc),guard,8)!=saved)boundary(h,K(a7e1604));
    return mode;
}

static void read_hit(Host *h,const U x[31],U search){
    U lookup=search+0x120,query=lookup+0x80;
    U tree=read_at(h,K(a7e0fe8),lookup+0x18,8);
    uint32_t index=(uint32_t)read_at(h,K(a7e0fec),lookup+0x14,4);
    write_at(h,K(a7e0ff0),lookup,4,0);
    if(read_at(h,K(a7e164c),lookup,4))boundary(h,K(a7e1690));
    if(!read_at(h,K(a7e1650),x[26]+8,8)){
        U owner=read_at(h,K(a7e1658),x[26],8);
        (void)read_at(h,K(a7e165c),owner+0x180,8);
    }
    U key_len,value_len;
    U key=leaf_key(h,tree,index,&key_len);
    U value=leaf_value(h,tree,index,&value_len);
    U capacity=read_at(h,K(a7e1758),query+0x1c,4);
    h->out->value=(value_len>capacity || key_len>KEY_CAPACITY)?34:0;
    copy_small(h,x[25],key,key_len<KEY_CAPACITY?key_len:KEY_CAPACITY);
    write_at(h,K(a7e1798),query+0x18,4,key_len);
    capacity=read_at(h,K(a7e179c),query+0x1c,4);
    copy_small(h,x[25]+KEY_CAPACITY,value,value_len<capacity?value_len:capacity);
    write_at(h,K(a7e17b4),query+0x1c,4,value_len);
    h->out->stop=K(a7e1014);
}

static void relinquish_owner(Host *h,U state){
    U word=read_at(h,K(802879c),state,8);
    if(word==UINT64_MAX)boundary(h,K(8028818));
    if((word&UINT64_C(0x5000000000))==UINT64_C(0x5000000000))boundary(h,K(8028838));
    U thread=0;
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,K(80287b4),
                                         UINT64_C(0xd538d088),&thread))
        stop(h,3,K(80287b4),UINT64_C(0xd538d088),0);
    h->out->actions++;
    U tid=read_at(h,K(80287b8),thread+0x4a0,4);
    for(;;){
        if((word&0xfffff)!=tid)boundary(h,K(8028858));
        U observed=read_at(h,K(80287dc),state,8);
        if(observed==word){
            write_at(h,K(80287dc),state,8,word&UINT64_C(0xffffff5ffff00000));
            if(word&(UINT64_C(1)<<37))boundary(h,K(80287f8));
            return;
        }
        word=observed;
    }
}

static void release_cached_root(Host *h,U tree,U owner){
    U flags=read_at(h,K(a7f2f7c),tree+0x10,8);
    if(flags&0xc)boundary(h,K(a7f2f88));
    if(flags&UINT64_C(0xc00000000))boundary(h,K(a7f2fa4));
    if(!(flags&UINT64_C(0x80000008)) &&
       read_at(h,K(a7f2fc4),tree+0x24,2)!=13 &&
       !(read_at(h,K(a7f2fd0),tree+0x20,1)&1)){
        (void)read_at(h,K(802dcd0),owner+0xfa,2);
        boundary(h,K(802dcd4));
    }
    (void)read_at(h,K(a7f2ffc),tree+0x70,8);
    (void)read_at(h,K(a7f3000),tree+0x24,4);
    (void)read_at(h,K(a7f3000),tree+0x28,4);
    U status=read_at(h,K(a7f3008),tree+0x20,4);
    write_at(h,K(a7f3008),tree+0x20,4,status);
    relinquish_owner(h,read_at(h,K(a7f316c),tree+0x18,8));
    if(status&1)boundary(h,K(a7f3178));
}

/* A7F2F14, mode 5. The last CAS replaces the high count with a thread owner. */
static void release_shared_ref(Host *h,U tree){
    U owner=read_at(h,K(a7f2f3c),tree,8);
    if(!read_at(h,K(a7f2f3c),tree+8,8))
        (void)read_at(h,K(a7f2f44),owner+0x180,8);
    U state=read_at(h,K(a7f2f4c),tree+0x18,8);
    U word=read_at(h,K(80282bc),state,8);
    if(word==UINT64_MAX)boundary(h,K(8028408));
    if((word&UINT64_C(0x5000000000))==UINT64_C(0x5000000000))boundary(h,K(8028428));
    U thread=0;
    if(!h->bus->action || !h->bus->action(h->bus->opaque,MAPPER_MRS,K(80282d4),
                                         UINT64_C(0xd538d088),&thread))
        stop(h,3,K(80282d4),UINT64_C(0xd538d088),0);
    h->out->actions++;
    U tid=read_at(h,K(80282d8),thread+0x4a0,4)&0xfffff;
    word=read_at(h,K(80282e0),state,8);
    for(;;){
        if(!(word>>40))boundary(h,K(802839c));
        if(word&0xfffff)boundary(h,K(802835c));
        int last=(word>>40)==1;
        U pc=last?K(8028334):K(8028348);
        U observed=read_at(h,pc,state,8);
        if(observed==word){
            U next=word-(UINT64_C(1)<<40);
            if(last)next=(next&UINT64_C(0xffffff7ffff00000))|tid;
            write_at(h,pc,state,8,next);
            if(last){
                atomic_thread_fence(memory_order_acquire); /* 80283D0 DMB ISHLD */
                release_cached_root(h,tree,owner);
            }
            return;
        }
        word=observed;
    }
}

static void drop_leaf(Host *h,U tree){
    upl_object_unlock_result child;
    upl_object_unlock_reference(h->bus,tree+0xb0,K(802e8c8),
                                UPL_UNLOCK_SERIAL_SINGLE_PE,NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    if(child.value!=1)boundary(h,K(802e8e0));
    release_shared_ref(h,tree);
}

static void finish_lookup(Host *h,const U x[31]){
    if(x[26] && !(uint32_t)x[0]){
        U hint=read_at(h,K(a7e1020),x[28]+0x70,8);
        write_at(h,K(a7e1024),x[26],8,hint);
        write_at(h,K(a7e1024),x[26]+8,8,x[19]);
    }
    drop_leaf(h,x[28]);
    h->out->value=x[0];
    h->out->returned=1;
    h->out->stop=K(a79e8cc);
}

static int inode_item(Host *h,U iter,U tree,uint32_t index){
    U key_len,value_len;
    U key=leaf_key(h,tree,index,&key_len);
    write_at(h,K(a7d84a0),iter+0x120,8,key);
    write_at(h,K(a7d84ac),iter+0x90,4,key_len);
    U value=leaf_value(h,tree,index,&value_len);
    write_at(h,K(a7d74d4),iter+0xe0,8,value);
    write_at(h,K(a7d7514),iter+0x8c,4,value_len);
    key=read_at(h,K(a79e464),iter+0x120,8);
    value_len=read_at(h,K(a79e468),iter+0x8c,4);
    key_len=read_at(h,K(a79e468),iter+0x90,4);
    value=read_at(h,K(a79e46c),iter+0xe0,8);
    if(read_at(h,K(a7a0b14),iter+0x81,1))boundary(h,K(a7a0b18));
    if(read_at(h,K(a7a0b18),iter+0x82,1))boundary(h,K(a7a0b2c));
    U packed=read_at(h,K(a7a0b90),key,8);
    U wanted=read_at(h,K(a7a0b98),iter+0x78,8);
    if((packed&UINT64_C(0x0fffffffffffffff))!=wanted)return 0;
    if(read_at(h,K(a7a0ba4),iter+0x80,1))boundary(h,K(a7a0bac));
    U callback=read_at(h,K(a7a0b54),iter+0x68,8);
    U ctx=read_at(h,K(a7a0b54),iter+0x70,8);
    if(callback!=K(a7a0c78))boundary(h,callback);
    h->out->pending=(service_table_call){.pc=K(a79e478),.target=callback,
        .return_pc=K(a79e47c),.defined_argument_mask=31,
        .arguments={key,key_len,value,value_len,ctx}};
    h->out->stop=callback;
    return 1;
}

static void inode_first(Host *h,const U x[31],U search){
    U iter=search+0x180;
    U tree=read_at(h,K(a7e1c18),iter+0x1a0,8);
    U hint=read_at(h,K(a7e1c1c),tree+0x70,8);
    U dest=x[27];
    write_at(h,K(a7e1c20),dest,8,hint);
    write_at(h,K(a7e1c20),dest+8,8,tree);
    write_at(h,K(a79e40c),iter+0x48,4,4);
    write_at(h,K(a79e410),iter+0x120,8,0);
    write_at(h,K(a79e414),iter+0xe0,8,0);
    write_at(h,K(a79e418),iter+0x8c,4,0);
    write_at(h,K(a79e418),iter+0x90,4,0);
    tree=read_at(h,K(a79e41c),iter+0x1a0,8);
    uint32_t index=(uint32_t)read_at(h,K(a79e420),iter+0xa0,4);
    U node=read_at(h,K(a79e424),tree+0xc0,8);
    if(index>=read_at(h,K(a79e428),node+0x24,4))boundary(h,K(a79e49c));
    if(!inode_item(h,iter,tree,index)){
        h->out->value=0x80000000u;
        h->out->stop=K(a79e588);
    }
}

static void inode_cleanup(Host *h,const U x[31],U iter,uint32_t status){
    h->out->value=status;
    U tree=read_at(h,K(a79e0f0),iter+0x1a0,8);
    if(tree)drop_leaf(h,tree);
    U charged=read_at(h,K(a79e10c),K(ae14de0),8);
    write_at(h,K(a79e10c),K(ae14de0),8,charged-x[25]);
    h->out->pending=(service_table_call){.pc=K(a79e118),.target=K(85ed510),
        .return_pc=K(a79e11c),.defined_argument_mask=3,.arguments={x[26],x[25]}};
    boundary(h,K(85ed510));
}

static void inode_next(Host *h,const U x[31],U iter){
    if((uint32_t)x[0]){
        inode_cleanup(h,x,iter,(uint32_t)x[0]);
        return;
    }
    uint32_t index=(uint32_t)x[27]+1;
    U node=read_at(h,K(a79e484),x[24]+0xc0,8);
    if(index>=read_at(h,K(a79e488),node+0x24,4))boundary(h,K(a79e494));
    if(!inode_item(h,iter,x[24],index))inode_cleanup(h,x,iter,0x80000000u);
}

static void inode_return(Host *h,const U x[31],U iter){
    uint32_t status=(uint32_t)(x[28]?x[28]:x[23]);
    U tree=read_at(h,K(a79e5cc),iter+0x50,8);
    if(x[20]&0x800)boundary(h,K(a79e5d4));
    release_shared_ref(h,tree);
    if(status==2 || status==0x80000000u)status=0;
    if(x[19])write_at(h,K(a79e618),x[19],4,!status);
    U saved=read_at(h,K(a79e61c),iter+0x228,8);
    U guard=read_at(h,K(a79e624),K(7f64ef8),8);
    if(read_at(h,K(a79e628),guard,8)!=saved)boundary(h,K(a79e654));
    h->out->value=status;
    h->out->stop=K(a79d804);
}

static void dispatch_xattr(Host *h,U pc,U table,U tag,U target){
    if(!tag || tag>14)boundary(h,pc);
    int32_t offset=(int32_t)read_at(h,pc,table+4*(tag-1),4);
    U next=pc+4+(U)(int64_t)offset;
    if(next!=target)boundary(h,next);
}

static U allocate_record(Host *h,U size){
    U args[4]={K(7f71250)|1,size,0x1f1004,0};
    iomalloc_allocator_result child;
    iomalloc_zone_cache_reference(h->bus,K(8026c54),args,K(a79fa44),NULL,NULL,&child);
    h->out->reads+=child.reads;
    h->out->writes+=child.writes;
    h->out->actions+=child.actions;
    if(child.status || !child.returned){
        h->out->pending=child.pending;
        stop(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    if(!child.value)boundary(h,K(a79fa5c));
    U charged=read_at(h,K(a79fa54),K(ae14de0),8);
    write_at(h,K(a79fa54),K(ae14de0),8,charged+size);
    return child.value;
}

/* A79F53C builds a distinct allocation with the name immediately followed
 * by the unaligned xattr payload. The compact key's top nibble is the type. */
static void decode_record(Host *h,const U x[31],U sp){
    U key=x[21],value=x[25];
    U key_size=read_at(h,K(a79e914),sp+0x18,4);
    U value_size=read_at(h,K(a79e914),sp+0x1c,4);
    check_key(h,key,key_size);
    if(value && (value_size<4 || read_at(h,K(a7a0404),value+2,2)>value_size-4))
        boundary(h,K(a7a05e4));
    U tag=read_at(h,K(a79f5a4),key,8)>>60;
    dispatch_xattr(h,K(a79f5cc),K(a7a0284),tag,K(a79f628));
    if(!value)boundary(h,K(a79f57c));
    U size=24+read_at(h,K(a79f630),key+8,2);
    size+=read_at(h,K(a79f638),value+2,2);
    if(size>UINT16_MAX)boundary(h,K(a79f57c));
    dispatch_xattr(h,K(a79f7c4),K(a7a02bc),tag,K(a79f8d0));
    U record=allocate_record(h,size);
    U packed=read_at(h,K(a79fc40),key,8);
    write_at(h,K(a79fc48),record+8,8,packed&UINT64_C(0x0fffffffffffffff));
    tag=packed>>60;
    write_at(h,K(a79fc50),record,1,tag);
    write_at(h,K(a79fc58),record+1,1,1);
    write_at(h,K(a79fc5c),record+2,2,size);
    dispatch_xattr(h,K(a79fc7c),K(a7a0308),tag,K(a79fdac));
    U capacity=read_at(h,K(a79fdb0),key+8,2);
    write_at(h,K(a79fdb4),record+0x14,2,capacity);
    U name_bytes=apfs_string_length(h,read_at,key+10)+1;
    if(name_bytes<capacity)copy_small(h,record+24,key+10,name_bytes);
    else if(capacity){
        copy_small(h,record+24,key+10,capacity-1);
        write_at(h,K(812602c),record+24+capacity-1,1,0);
    }
    U flags=read_at(h,K(a79fdc8),value,2);
    write_at(h,K(a79fdcc),record+0x10,4,flags);
    U payload=read_at(h,K(a79fdd0),value+2,2);
    write_at(h,K(a79fdd4),record+0x16,2,payload);
    U name=read_at(h,K(a79fdd8),record+0x14,2);
    copy_small(h,record+24+name,value+4,payload);
    write_at(h,K(a79e928),x[19],8,record);
    h->out->value=record;
    h->out->stop=K(a79e92c);
}

int apfs_query_reference(const mapper_bus *bus,U entry,const U x[31],U sp,
                         unsigned profile,const upl_context_free_cpu *cpu,
                         apfs_query_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    Host h={.bus=bus,.out=out};
    if(setjmp(h.escape))return (int)out->status;
    if(!x)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a79d774))inode_request(&h,x,sp);
    else if(entry==K(a79e0a4))inode_descend(&h,x,sp);
    else if(entry==K(a79e47c))inode_next(&h,x,sp);
    else if(entry==K(a79e588))inode_cleanup(&h,x,sp,(uint32_t)x[0]);
    else if(entry==K(a79e11c))inode_return(&h,x,sp);
    else if(entry==K(808de20))allocate_zone(&h,x[0],x[30]);
    else if(entry==K(a79e804))allocate_zone(&h,read_at(&h,K(a79e804),x[28]+0xd28,8),K(a79e80c));
    else if(entry==K(a79e80c))prepare_query(&h,x,sp,cpu);
    else if(entry==K(a79ee8c))select_tree(&h,x,sp);
    else if(entry==K(a79e8a0))descend(&h,x,sp);
    else if(entry==K(a7d9c88))search_leaf(&h,x);
    else if(entry==K(a7e13a4)){
        if(publish_leaf(&h,x,sp)==3)inode_first(&h,x,sp);
        else read_hit(&h,x,sp);
    }
    else if(entry==K(a7e1014))finish_lookup(&h,x);
    else if(entry==K(a79e914))decode_record(&h,x,sp);
    else if(entry==K(a79e8cc)){
        release_shared_ref(&h,x[26]);
        out->value=(uint32_t)x[0];
        out->stop=out->value?K(a79e8dc):K(a79e914);
    }
    else boundary(&h,entry);
    return 0;
}
