/* 21G93 APFS source-inode producer. Native allocations retain their real ABI. */
#include "apfs_vnode_prepare.h"
#include "apfs_string.h"
#include "object_lock.h"
#include "ubc_setsize.h"
#include "../typed_heap/iomalloc_allocator.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;apfs_vnode_prepare_result*r;U x[31],sp;
 unsigned profile,joined;service_table_invoke_fn invoke;void*opaque;jmp_buf j;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->j,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void zero(H*h,U pc,U a,unsigned n){for(unsigned j=0;j<n;j+=8)wr(h,pc,a+j,8,0);}
static void add(H*h,U pc,U a,unsigned n,U v){U old=rd(h,pc,a,n);wr(h,pc,a,n,old+v);}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))stop(h,3,pc,word,0);h->r->actions++;return v;}
static void pending(H*h,U pc,U target,U ret,U mask,const U a[8]){
 h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,.defined_argument_mask=mask};
 memcpy(h->r->pending.arguments,a,sizeof(h->r->pending.arguments));
 if(target==K(8026c54)){
  iomalloc_allocator_result r;
  if(h->profile==15)
   iomalloc_zone_cache_reference(h->b,target,a,ret,h->invoke,h->opaque,&r);
  else
   iomalloc_allocator_reference(h->b,target,a,ret,h->invoke,h->opaque,&r);
  h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;h->r->pending=r.pending;
  if(r.status||!r.returned)stop(h,r.status?r.status:4,r.stop,r.missing,r.width);
  if(h->profile==15){
   /* IOMallocZero accounts the requested bytes. The typed key uses a
    * tail branch to kalloc and returns directly to the APFS caller. */
   if(ret==K(85ed4f4)){
    if(r.value)add(h,K(85ed500),K(aba38a8),8,a[1]);
    ret=h->x[30];
   }
   h->r->value=r.value;
   h->r->returned=1;
   stop(h,0,ret,0,0);
  }
  stop(h,4,ret,ret,0);
 }
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,&h->r->pending,&r);
 if(r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);
 /* A new allocator/access-policy result needs its own explicit implementation. */
 stop(h,4,ret,ret,0);
}
static void alloc_scratch(H*h,U size){
 U a[8]={K(7ad5e60),size,0x31004,0};
 /* IOMalloc's prologue is private; its real first external call is kalloc. */
 pending(h,K(85ed4f0),K(8026c54),K(85ed4f4),15,a);
}
static unsigned cached_inode(H*h,unsigned second,U volume,U vnode,U out){
 U thread=mrs(h,K(815b5a4),UINT64_C(0xd538d080));
 U pc=second?K(a73872c):K(a738698),off=second?0x1ef8:0x1e60;
 if(rd(h,pc,volume+off,8)!=thread)return 0;
 pc=second?K(a738738):K(a7386a4);off=second?0x1f08:0x1e70;
 if(rd(h,pc,volume+off,8)!=vnode)return 0;
 U node=rd(h,second?K(a73875c):K(a7386c8),volume+(second?0x1f10:0x1e78),8);
 if(!node){U a[8]={K(799b3b2)};pending(h,second?K(a738794):K(a738700),K(872d078),second?K(a738798):K(a738704),1,a);}
 wr(h,second?K(a738764):K(a7386d0),out,8,node);return 1;
}
static void lock_inode(H*h,U lock,U resume){
 if(h->joined){
  pair(h,K(802dc18),h->sp-0x20,h->x[20],h->x[19]);
  pair(h,K(802dc1c),h->sp-0x10,h->x[29],resume);
 }
 upl_object_lock_result r;upl_object_lock_reference(h->b,K(802dc10),lock,resume,h->profile&1,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 if(h->joined){
  h->x[29]=rd(h,K(802dcac),h->sp-0x10,8);
  h->x[30]=rd(h,K(802dcac),h->sp-8,8);
  h->x[20]=rd(h,K(802dcb0),h->sp-0x20,8);
  h->x[19]=rd(h,K(802dcb0),h->sp-0x18,8);
  if(h->x[30]!=resume)stop(h,4,h->x[30],h->x[30],0);
 }
}
/* Actual SIMD strlen read order, including its image-resident mask tables. */
static U string_read(void *host,U pc,U address,unsigned width){
    return rd(host,pc,address,width);
}
static U length(H*h,U src){
    return apfs_string_length(h,string_read,src);
}
static void save_frame(H *h,U pc,U base,U lr);
static void metadata(H*h,U volume,U objectid,U tree,U key,U filename,U out){
 U s=h->sp-0x70;
 if(h->joined)save_frame(h,K(a79e660),s+0x10,K(a7092b4));
 wr(h,K(a79e694),s+8,8,0);
 U len=length(h,filename);wr(h,K(a79e6a8),out,8,0);
 U n=len+0x19;if(n<len||(n>>63))n=UINT64_C(1)<<63;
 h->r->value=n;
 if(h->joined){
  U *x=h->x;
  x[19]=out;x[20]=tree;x[21]=key;x[22]=volume;x[23]=len;
  x[24]=n;x[25]=objectid;x[26]=filename;x[28]=len+1;x[29]=s+0x60;
  h->sp=s;
 }
 U a[8]={K(7f70f30)|1,n,0x1f1004,0};
 /* The wrapper really ORs descriptor bit0 and tail-Bs to the common allocator. */
 pending(h,K(85ed574),K(8026c54),K(a79e6dc),15,a);
}
static void boundary(H *h,U pc){
    stop(h,4,pc,pc,0);
}

/* Post-allocation A79E6DC. The key uses the attribute name, independently
 * of the display name selected later from the source inode's xfields. */
static void build_attribute_key(H *h){
    U key=h->x[0], name=h->x[26], capacity=h->x[28];
    if(!key)boundary(h,K(a79e778));
    wr(h,K(a79e6e8),h->sp,8,h->x[19]);
    add(h,K(a79e6f4),K(ae14de0),8,h->x[23]+0x19);
    wr(h,K(a79e6fc),key,2,4);
    wr(h,K(a79e700),key+8,8,h->x[25]);
    U count=length(h,name);
    if(count+1<capacity)boundary(h,K(8126004));
    if(capacity){
        U n=capacity-1;
        if(n>=64)boundary(h,K(7fc0a74));
        for(U i=0;i<n;){
            unsigned size=n-i>=8 ? 8 : 1;
            U data=rd(h,size==8 ? K(7fc0af8) : K(7fc0b10),name+i,size);
            wr(h,size==8 ? K(7fc0afc) : K(7fc0b14),key+0x18+i,size,data);
            i+=size;
        }
        wr(h,K(812602c),key+0x18+n,1,0);
    }
    wr(h,K(a79e714),key+0x14,2,capacity);
    if(h->joined){
        h->x[19]=4;
        h->x[27]=key;
        save_frame(h,K(a79e7c0),h->sp-0x60,K(a79e73c));
    }
    U kind=rd(h,K(a79e7f4),key,1);
    if(kind!=4)boundary(h,K(a79e984));
    U selector=rd(h,K(a79e9f0),K(a79eb44),4);
    if(selector!=0xd4)boundary(h,K(a79e9fc));
    if(h->profile==15){
        if(h->joined){
            U *x=h->x,tree=x[20];
            /* BICS/CSINC selects the default tree for ordinary object IDs.
             * The kind-4 jump-table entry returns this argument in W0. */
            x[0]=(UINT64_C(0x0fffffffffff0000)&~x[25])?1:x[19];
            x[19]=h->sp+8;x[20]=x[22];x[22]=tree;x[23]=x[21];
            x[24]=key;x[25]=x[0];x[28]=K(ae14000);
            x[29]=h->sp-0x10;x[30]=K(a79e7fc);
            h->sp-=0x80;
            h->r->value=x[0];
        }
        h->r->stop=K(a79e804);
        return;
    }
    U zone=rd(h,K(a79e804),K(ae14d28),8);
    U args[8]={zone};
    pending(h,K(a79e808),K(808de20),K(a79e80c),1,args);
}

static void restore_frame(H *h,U pc,U base,U x[31]);
/* The staged caller supplies restored registers. A joined caller consumes
 * the saved pairs from the live bus after publishing the output pointer. */
static void attribute_result(H *h){
    U out=rd(h,K(a79e76c),h->sp,8);
    U found=rd(h,K(a79e76c),h->sp+8,8);
    wr(h,K(a79e770),out,8,found);
    if(h->joined){
        h->x[0]=h->x[20];
        restore_frame(h,K(a79e798),h->sp+0x10,h->x);
        if(h->x[30]!=K(a7092b4))boundary(h,h->x[30]);
    }
    U record=rd(h,K(a7092b4),h->x[29]-0x68,8);
    U caller_sp=h->sp+0x70;
    h->x[27]=record;
    if(record){
        if(h->joined){
            h->x[23]=h->x[0];
            if((uint32_t)h->x[0])boundary(h,K(a7094d8));
        }
        U flags=rd(h,K(a7092c4),record+0x10,4);
        if(flags&4)boundary(h,K(a709378));
        wr(h,K(a7092cc),caller_sp+0x3c,4,h->x[24]);
        if(flags&2){
            U bits=rd(h,K(a709380),h->x[28]+0x98,8);
            wr(h,K(a709388),h->x[28]+0x98,8,bits|UINT64_C(0x2000000000));
        }else if(!(flags&1))boundary(h,K(a7092d8));
    }else{
        wr(h,K(a70935c),caller_sp+0x3c,4,h->x[24]);
        if(!(uint32_t)h->x[21])boundary(h,K(a7094dc));
        if(rd(h,K(a70936c),caller_sp+0x3c,4)&4)boundary(h,K(a7094dc));
    }
    h->r->value=record;
    h->r->stop=K(a70938c);
}

/* A70938C, after the metadata decision. The descriptor length includes
 * the terminator. A short first name stops the scan even if more follow. */
static void select_resource_name(H *h){
 U inode=h->x[25],params=h->x[26],fp=h->x[29];
 h->r->source_inode=inode;
 h->r->params=params;
 zero(h,K(a709390),params+0x80,32);
 zero(h,K(a709394),params+0x60,32);
 wr(h,K(a70939c),fp-0xac,4,0x8400);
 U count=rd(h,K(a7093a0),inode+0x148,2);
 U scratch=rd(h,K(a7093ac),h->sp+0x78,8);
 U name=K(797234a);
 if(count){
  U descriptor=rd(h,K(a7093b8),inode+0x150,8);
  uint32_t offset=0;
  for(U index=0;index<count;index++,descriptor+=4){
   if(rd(h,K(a7093c0),descriptor,1)==4){
    if(rd(h,K(a7093e8),descriptor+2,2)>1)
     name=rd(h,K(a70979c),inode+0x158,8)+offset;
    break;
   }
   uint32_t size=(uint32_t)rd(h,K(a7093cc),descriptor+2,2);
   offset+=(size+7)&~7u;
  }
 }
 pair(h,K(a7093fc),h->sp,name,K(79716f9));
 U args[8]={scratch,0x400,K(797235a)};
 if(h->joined){
  memcpy(h->x,args,3*sizeof(U));
  h->x[24]=scratch;
  h->x[30]=K(a709414);
  h->r->stop=K(8497994);
  return;
 }
 pending(h,K(a709410),K(8497994),K(a709414),7,args);
}

/* Continue with the formatter's actual byte count and preserved X24. */
static void resource_params(H *h){
 U params=h->x[26],fp=h->x[29],scratch=h->x[24],node=h->x[28];
 h->r->params=params;
 h->r->node=node;
 wr(h,K(a709414),fp-0x98,8,scratch);
 wr(h,K(a70941c),fp-0x90,4,0x400);
 wr(h,K(a709420),fp-0x88,8,scratch);
 wr(h,K(a709424),fp-0x80,4,h->x[0]);
 zero(h,K(a70942c),h->sp+0xf8,16);
 zero(h,K(a709430),params+0x18,16);
 zero(h,K(a709434),params+0x28,16);
 zero(h,K(a709438),params+0x38,16);
 zero(h,K(a70943c),params+0x48,16);
 U source=rd(h,K(a709440),h->sp+0x58,8);
 U mount=rd(h,K(81d0fb4),source+0xd8,8);
 wr(h,K(a709448),h->sp+0xf0,8,mount);
 wr(h,K(a709458),h->sp+0xf8,4,1);
 pair(h,K(a70945c),h->sp+0x100,K(799b43d),0);
 U ops=rd(h,K(a709464),K(ae14880),8);
 pair(h,K(a709468),h->sp+0x110,node,ops);
 wr(h,K(a709470),h->sp+0x138,8,fp-0xb0);
 wr(h,K(a709478),h->sp+0x140,4,6);
 h->r->vtype=1;
 h->r->prepared=1;
 lock_inode(h,node+0xa0,K(a709488));
 U args[8]={0,0x58,h->sp+0xf0,h->sp+0xa0};
 if(h->joined){
  memcpy(h->x,args,4*sizeof(U));
  h->x[26]=node+0xa0;
  h->x[30]=K(a70949c);
  h->r->stop=K(81a9158);
  return;
 }
 pending(h,K(a709498),K(81a9158),K(a70949c),15,args);
}

/* vnode_initialize -> vnode_create_internal, existing vnode, ordinary
 * VNCREATE_FLAVOR. Stop immediately after publishing v_data. */
static void publish_vnode(H *h){
 U *x=h->x,params=x[2],slot=x[3];
 if(h->joined)pair(h,K(81a9160),h->sp-0x10,x[29],x[30]);
 if(!rd(h,K(81a9168),slot,8))stop(h,4,K(81a9184),K(81a9184),0);
 if(h->joined){
  x[4]=0;
  x[29]=rd(h,K(81a9174),h->sp-0x10,8);
  x[30]=rd(h,K(81a9174),h->sp-8,8);
  h->sp-=0xf0;
  save_frame(h,K(81a3514),h->sp+0x90,x[30]);
  x[29]=h->sp+0xe0;
 }
 U vnode=rd(h,K(81a353c),slot,8);
 if(vnode)wr(h,K(81a3544),slot,8,0);
 if(!params||rd(h,K(81a3550),params+8,4)==8)
  stop(h,4,K(81a35a8),K(81a35a8),0);
 if((uint32_t)x[0]==0x5456&&(uint32_t)x[1]==0x88)
  stop(h,4,K(81a3574),K(81a3574),0);
 if((uint32_t)x[0]||(uint32_t)x[1]!=0x58)
  stop(h,4,K(81a35a8),K(81a35a8),0);
 if(!vnode)stop(h,4,K(81a3664),K(81a3664),0);

 U thread=mrs(h,K(81a361c),UINT64_C(0xd538d097));
 U owner=rd(h,K(81a3620),thread+0x4a0,4);
 U old=rd(h,K(81a3628),vnode+8,8);
 wr(h,K(81a3628),vnode+8,8,old?old:owner);
 if(old)stop(h,4,K(81a49c8),K(81a49c8),0);
 U flags=rd(h,K(81a3634),vnode+0x58,2);
 wr(h,K(81a363c),vnode+0x58,2,flags&~UINT64_C(0x10));
 owner=rd(h,K(81a3640),thread+0x4a0,4);
 old=rd(h,K(81a3648),vnode+8,4);
 wr(h,K(81a3648),vnode+8,4,old==owner?0:old);
 if(old!=owner)stop(h,4,K(81a3654),K(81a3654),0);

 x[26]=rd(h,K(81a3f80),params+0x18,8);
 x[23]=rd(h,K(81a3f84),params+0x48,8);
 U ops=rd(h,K(81a3f88),params+0x28,8);
 wr(h,K(81a3f8c),vnode+0xd0,8,ops);
 U type=rd(h,K(81a3f90),params+8,4);
 wr(h,K(81a3f94),vnode+0x70,2,type);
 U node=rd(h,K(81a3f98),params+0x20,8);
 wr(h,K(81a3f9c),vnode+0xe0,8,node);
 if(h->joined){
  x[2]=old;x[8]=type;x[9]=node;
  x[19]=vnode+8;x[20]=slot;x[21]=vnode;x[22]=0;x[24]=params;
 }
 h->r->params=params;
 h->r->node=node;
 h->r->vtype=(uint16_t)type;
 h->r->prepared=1;
 h->r->stop=K(81a3fa0);
}

static void resource_data(H *h);
static void stream_attached(H *h);

/* Carry the caller's callee-saves across the snprintf call and the tail
 * branch from vnode_initialize into vnode_create_internal. */
int apfs_vnode_constructor_step(const mapper_bus *bus,U pc,U x[31],U *sp,
                                apfs_vnode_prepare_result *out){
    if(!out || !sp || !x)return 4;
    memset(out,0,sizeof(*out));
    H h={.b=bus,.r=out,.sp=*sp,.profile=7,.joined=1};
    memcpy(h.x,x,sizeof(h.x));
    if(setjmp(h.j))return (int)out->status;
    if(pc==K(a70938c))select_resource_name(&h);
    else if(pc==K(a709414))resource_params(&h);
    else if(pc==K(81a9158))publish_vnode(&h);
    else if(pc==K(a709694))resource_data(&h);
    else if(pc==K(a709750))stream_attached(&h);
    else boundary(&h,pc);
    memcpy(x,h.x,sizeof(h.x));
    *sp=h.sp;
    return 0;
}

/* vnode_initialize returns an errno, with the vnode in the stack slot. */
static void link_resource_vnode(H *h){
    if((uint32_t)h->x[0])stop(h,4,K(a7094a0),K(a7094a0),0);
    wr(h,K(a709674),h->sp+0x30,8,h->x[26]);
    U vnode=rd(h,K(a709678),h->sp+0xa0,8);
    wr(h,K(a70967c),h->sp+0xa0,8,0);
    wr(h,K(a709680),h->x[22],8,0);
    wr(h,K(81d1cc4),vnode+0x72,2,25);
    wr(h,K(a709690),h->x[28]+0x20,8,vnode);
    h->r->node=h->x[28];
    h->r->value=vnode;
    h->r->stop=K(a709694);
}

static void set_resource_size(H *h,U size,U ret){
    ubc_setsize_result child;
    ubc_setsize_reference(h->b,h->x[26],size,ret,h->profile,&child);
    h->r->reads+=child.reads;
    h->r->writes+=child.writes;
    if(child.status || !child.returned){
        h->r->pending=child.pending;
        stop(h,child.status ? child.status : 4,child.stop,child.missing,child.width);
    }
}

static void register_resource(H *h){
    U inode=h->x[25], node=h->x[28];
    if(rd(h,K(a7098b0),inode+0x9e,1)&1){
        U bits=rd(h,K(a7098b8),node+0x98,8);
        wr(h,K(a7098c0),node+0x98,8,bits|UINT64_C(0x1000000000000));
        U args[8]={h->x[20]};
        pending(h,K(a7098c8),K(a7cc3c8),K(a7098cc),1,args);
    }
    U name=rd(h,K(a7098ec),h->sp+0x80,8);
    if(h->joined){
        U *x=h->x;
        x[0]=x[20];x[1]=node;x[2]=name;x[30]=K(a7098f4);
        h->sp-=0x70;
        pair(h,K(a79be38),h->sp+0x30,x[24],x[23]);
        pair(h,K(a79be3c),h->sp+0x40,x[22],x[21]);
        pair(h,K(a79be40),h->sp+0x50,x[20],x[19]);
        pair(h,K(a79be44),h->sp+0x60,x[29],x[30]);
        x[29]=h->sp+0x60;
        x[19]=node;x[21]=x[0];x[20]=name;x[24]=K(ae14000);
    }
    if(rd(h,K(a79be54),node+0x18,8))boundary(h,K(a79c030));
    U volume_id=rd(h,K(a79be5c),node+0x28,4);
    if(!volume_id)boundary(h,K(a79c07c));
    U id=rd(h,K(a79be68),node+8,4);
    U mask=rd(h,K(a79be74),K(ae14d44),4);
    h->r->value=(uint32_t)(id+volume_id)&mask;
    if(h->joined){
        h->x[8]=h->r->value;
        h->x[9]=mask;
    }
    h->r->node=node;
    h->r->stop=K(a79be7c);
}

static void resource_data(H *h){
    U *x=h->x, record=x[27], node=x[28], sp=h->sp;
    if((uint32_t)x[21] && !record){
        U args[8]={x[20],x[25],node,0};
        pending(h,K(a7096ac),K(a7078b8),K(a7096b0),15,args);
    }
    U options=rd(h,K(a709700),sp+0x3c,4);
    U create=rd(h,K(a709708),sp+0x4c,4);
    x[22]=(options>>1)&create&1;
    if(rd(h,K(a709710),node+0x9c,1)&0x20){
        U size=rd(h,K(a709864),record+0x16,2);
        set_resource_size(h,size,K(a709870));
        register_resource(h);
        return;
    }
    U offset=rd(h,K(a709718),record+0x14,2);
    U data=record+offset+0x18;
    U stream[4];
    for(unsigned j=0;j<4;j++)
        stream[j]=rd(h,j<2 ? K(a709720) : K(a709724),data+j*8,8);
    for(unsigned j=0;j<4;j++)wr(h,K(a709728),sp+0xc0+j*8,8,stream[j]);
    U first=rd(h,K(a70972c),data+32,8);
    U last=rd(h,K(a70972c),data+40,8);
    pair(h,K(a709730),sp+0xe0,first,last);
    U args[8]={node+0x148,8,0x20,sp+0xc8,0x28};
    if(h->joined){
        memcpy(x,args,5*sizeof(U));
        x[30]=K(a709750);
        h->r->stop=K(a816844);
        return;
    }
    pending(h,K(a70974c),K(a816844),K(a709750),31,args);
}

static void stream_attached(H *h){
    if((uint32_t)h->x[0])boundary(h,K(a709754));
    U node=h->x[28];
    wr(h,K(a70987c),node+8,8,h->x[19]);
    U stream_id=rd(h,K(a709880),h->sp+0xc0,8);
    U size=rd(h,K(a709880),h->sp+0xc8,8);
    wr(h,K(a709884),node+0x40,8,stream_id);
    wr(h,K(a709888),node+0xe0,8,size);
    wr(h,K(a70988c),node+0xf8,8,size);
    set_resource_size(h,size,K(a709898));
    if(rd(h,K(a709898),h->x[25]+0x9a,1)&2){
        U bits=rd(h,K(a7098a0),node+0x98,8);
        wr(h,K(a7098a8),node+0x98,8,bits|0x20000);
    }
    wr(h,K(a7098ac),h->sp+0xb8,8,0);
    register_resource(h);
}

static void save_frame(H *h,U pc,U base,U lr){
    for(unsigned i=0;i<5;i++){
        unsigned r=28-2*i;
        pair(h,pc+4*i,base+16*i,h->x[r],h->x[r-1]);
    }
    pair(h,pc+20,base+0x50,h->x[29],lr);
}

static void outer_start(H *h){
    U sp=h->sp-0xa0;
    save_frame(h,K(a708c94),sp+0x40,h->x[30]);
    wr(h,K(a708cb4),sp+0x20,4,h->x[4]);
    pair(h,K(a708cc8),sp+0x28,0,0);
    wr(h,K(a708ccc),h->x[2],8,0);
    wr(h,K(a708cd0),sp+0x38,8,0);
    h->r->value=h->x[2];
    h->r->stop=K(a708cd4);
}

/* The outer caller passes the result pointer in X6, distinct from X3
 * (the constructed fsnode) and X4 (the empty vnode). */
static void outer_call(H *h){
    U sp=h->sp;
    wr(h,K(a708db0),sp+0x27,1,0);
    pair(h,K(a708db4),sp+8,h->x[20],h->x[28]);
    U flags=rd(h,K(a708dc0),sp+0x20,4);
    wr(h,K(a708dc4),sp,4,flags);
    U workspace=sp-0x210;
    save_frame(h,K(a709058),sp-0x60,K(a708de4));
    wr(h,K(a70908c),workspace+0x80,8,h->x[23]);
    (void)rd(h,K(a709098),sp+0x10,8);
    wr(h,K(a7090a0),workspace+0x198,8,0);
    zero(h,K(a7090a8),workspace+0x170,32);
    zero(h,K(a7090ac),workspace+0x150,32);
    h->r->value=h->x[19];
    h->r->stop=K(a7090b4);
}

/* The ordinary outer call resolves the source before taking any fsnode
 * bucket lock. A708F3C repeats the lookup after allocating an empty vnode. */
static void outer_source(H *h,U entry){
    U *x=h->x,sp=h->sp,inode,flags;
    if(entry==K(a708cd4)){
        U mount=rd(h,K(81d0fb4),x[0]+0xd8,8);
        U volume=rd(h,K(81cff50),mount+0x8f8,8);
        x[25]=volume;
        if(!cached_inode(h,0,volume,x[24],sp+0x30) &&
           !cached_inode(h,1,volume,x[24],sp+0x30)){
            U data=rd(h,K(81d10b4),x[24]+0xe0,8);
            wr(h,K(a708d0c),sp+0x30,8,data);
        }
        inode=rd(h,K(a708d10),sp+0x30,8);
        flags=rd(h,K(a708d14),inode+0x98,8);
        if(flags&(UINT64_C(1)<<46))boundary(h,K(a708d38));
        unsigned create=(uint32_t)x[21]!=0;
        if(!create && (rd(h,K(a708d60),inode+0x69,1)&0x80)){
            h->r->value=0x5d;
            h->r->stop=K(a709020);
            return;
        }
        U mode=rd(h,create?K(a708d20):K(a708d68),inode+0x88,2);
        if((mode&0xf000)!=0x8000){
            h->r->value=create?1:0x5d;
            h->r->stop=K(a709020);
            return;
        }
        wr(h,K(a708d7c),sp+0x18,8,inode);
    }else{
        inode=x[22];
        flags=rd(h,K(a708f3c),inode+0x98,8);
    }
    U id=rd(h,K(a708d80),inode+8,8);
    if((flags&1) && !id)id=rd(h,K(a708d8c),inode+0xd8,8);
    h->r->source_inode=inode;
    h->r->value=id;
    h->r->stop=K(a708d90);
}

static void restore_frame(H *h,U pc,U base,U x[31]){
    x[29]=rd(h,pc,base+0x50,8);
    x[30]=rd(h,pc,base+0x58,8);
    for(unsigned i=1;i<=5;i++){
        unsigned r=18+2*i;
        U address=base+0x50-16*i;
        x[r]=rd(h,pc+4*i,address,8);
        x[r-1]=rd(h,pc+4*i,address+8,8);
    }
}

int apfs_resource_unwind_reference(const mapper_bus *bus,U entry,U x[31],U *sp,
                                  apfs_vnode_prepare_result *out){
    if(!out || !sp || !x)return 4;
    memset(out,0,sizeof(*out));
    H h={.b=bus,.r=out,.sp=*sp,.profile=7,.joined=1};
    memcpy(h.x,x,sizeof(h.x));
    if(setjmp(h.j))return (int)out->status;
    if(entry==K(a79e8f0)){
        h.x[0]=h.x[24];
        restore_frame(&h,K(a79e8f4),h.sp+0x20,h.x);
        if(h.x[30]!=K(a79e73c))boundary(&h,h.x[30]);
        *sp+=0x80;
        out->stop=h.x[30];
        out->value=h.x[0];
    }else if(entry==K(a79e76c)){
        attribute_result(&h);
        *sp+=0x70;
    }else if(entry==K(81a4a8c)){
        h.x[0]=h.x[25];
        restore_frame(&h,K(81a4a90),h.sp+0x90,h.x);
        if(h.x[30]!=K(a70949c))boundary(&h,h.x[30]);
        h.sp+=0xf0;
        link_resource_vnode(&h);
        h.x[0]=h.x[26]=out->value;
        h.x[1]=25;
        h.x[30]=K(a709690);
        *sp=h.sp;
    }else boundary(&h,entry);
    memcpy(x,h.x,sizeof(h.x));
    return 0;
}

/* Both inode probes spill into the future lookup frame. Restore these
 * pairs before the A708C8C prologue reuses the same stack addresses. */
static unsigned resource_probe(H *h,U x[31],U sp,unsigned second){
    U save=second?K(a73870c):K(a738678);
    U restore=second?K(a738748):K(a7386b4);
    pair(h,save,sp-0x30,x[22],x[21]);
    pair(h,save+4,sp-0x20,x[20],x[19]);
    pair(h,save+8,sp-0x10,x[29],second?K(a709a7c):K(a709a68));
    unsigned found=cached_inode(h,second,x[21],x[26],sp+0x18);
    x[29]=rd(h,restore,sp-0x10,8);
    x[30]=rd(h,restore,sp-8,8);
    x[20]=rd(h,restore+4,sp-0x20,8);
    x[19]=rd(h,restore+4,sp-0x18,8);
    x[22]=rd(h,restore+8,sp-0x30,8);
    x[21]=rd(h,restore+8,sp-0x28,8);
    return found;
}

/* A758170 obtains the source vnode and the image-resident ResourceFork
 * name. A709A0C resolves the source a first time before the inner lookup. */
static void resource_call(H *h,U x[31],U *sp){
    U slot=*sp+0x20;
    wr(h,K(a758170),slot,8,0);
    U vnode=rd(h,K(a758174),x[19]+0x20,8);
    *sp-=0x70;
    for(unsigned i=0;i<4;i++){
        unsigned reg=26-2*i;
        pair(h,K(a709a14)+4*i,*sp+0x20+16*i,x[reg],x[reg-1]);
    }
    pair(h,K(a709a24),*sp+0x60,x[29],K(a758194));
    x[29]=*sp+0x60;
    wr(h,K(a709a2c),*sp+0x18,8,0);
    if(!slot)boundary(h,K(a709c00));
    U mount=rd(h,K(81d0fb4),vnode+0xd8,8);
    U volume=rd(h,K(81cff50),mount+0x8f8,8);
    if(!volume)boundary(h,K(a709c18));
    x[19]=slot;
    x[21]=volume;
    x[22]=x[23]=x[24]=0;
    x[25]=K(799ba38);
    x[26]=vnode;
    U node;
    if(resource_probe(h,x,*sp,0) || resource_probe(h,x,*sp,1))
        node=rd(h,K(a709a80),*sp+0x18,8);
    else
        node=rd(h,K(81d10b4),vnode+0xe0,8);
    if(!node)boundary(h,K(a709b0c));
    x[0]=x[26];
    x[1]=x[25];
    x[2]=x[19];
    x[3]=x[4]=x[5]=0;
    x[20]=node;
    x[30]=K(a709aa4);
    h->r->source_inode=node;
    h->r->stop=K(a708c8c);
}

static void resource_return(H *h,U x[31],U *sp){
    if(!(uint32_t)x[0]){
        if(rd(h,K(a709aac),x[19],8)){
            U parent=rd(h,K(a7cc3cc),x[21]+0x138,8);
            U info=rd(h,K(a7cc3d8),(parent?parent:x[21])+0xc0,8);
            U kind=rd(h,K(a7cc3dc),info+0x108,8)&0x109;
            if(kind==0x100 && !(rd(h,K(a709ac4),x[20]+0x98,4)&0x1000001))
                boundary(h,K(a709b24));
        }
        x[0]=0;
    }
    x[29]=rd(h,K(a709ae0),*sp+0x60,8);
    x[30]=rd(h,K(a709ae0),*sp+0x68,8);
    for(unsigned i=0;i<4;i++){
        unsigned reg=20+2*i;
        U addr=*sp+0x50-16*i;
        x[reg]=rd(h,K(a709ae4)+4*i,addr,8);
        x[reg-1]=rd(h,K(a709ae4)+4*i,addr+8,8);
    }
    *sp+=0x70;
    h->r->value=x[0];
    h->r->stop=x[30];
    h->r->returned=1;
}

int apfs_resource_call_reference(const mapper_bus *bus,U entry,U x[31],U *sp,
                                 unsigned profile,apfs_vnode_prepare_result *r){
    if(!r)return 4;
    memset(r,0,sizeof(*r));
    H h={.b=bus,.r=r,.profile=profile};
    if(setjmp(h.j))return (int)r->status;
    if(!x || !sp)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a758170))resource_call(&h,x,sp);
    else if(entry==K(a708c8c)){
        h.sp=*sp;
        memcpy(h.x,x,sizeof(h.x));
        outer_start(&h);
        h.sp-=0xa0;
        h.x[19]=x[2];
        h.x[20]=x[5];
        h.x[21]=x[3];
        h.x[23]=x[1];
        h.x[24]=x[0];
        h.x[29]=h.sp+0x90;
        outer_source(&h,K(a708cd4));
        h.x[26]=r->value;
        if(r->stop==K(a708d90)){
            h.x[22]=r->source_inode;
            h.x[28]=h.sp+0x27;
        }
        memcpy(x,h.x,sizeof(h.x));
        *sp=h.sp;
    }
    else if(entry==K(a709aa4))resource_return(&h,x,sp);
    else boundary(&h,entry);
    return 0;
}

int apfs_vnode_return_reference(const mapper_bus *bus,U entry,U x[31],U *sp,
                                unsigned profile,apfs_vnode_prepare_result *r){
    if(!r)return 4;
    memset(r,0,sizeof(*r));
    H h={.b=bus,.r=r,.profile=profile};
    if(setjmp(h.j))return (int)r->status;
    if(!x || !sp)boundary(&h,entry);
    if(profile!=7)stop(&h,3,entry,profile,0);
    if(entry==K(a709840)){
        x[0]=x[23];
        *sp+=0x1b0;
        restore_frame(&h,K(a709848),*sp,x);
        *sp+=0x60;
    }else if(entry==K(a708de4) || entry==K(a708f4c) || entry==K(a709020)){
        if(entry!=K(a709020)){
            if(entry==K(a708f4c)){
                x[27]=x[0];
                if((uint32_t)x[21] && (rd(&h,K(a708f54),*sp+0x20,4)&2))
                    boundary(&h,K(a708f5c));
                wr(&h,K(a708fb4),x[19],8,x[27]);
                if(rd(&h,K(a708fb8),x[22]+0x98,1)&0x18)boundary(&h,K(a708fc4));
            }else{
                if((uint32_t)x[0])boundary(&h,K(a708fac));
                if(rd(&h,K(a708de8),*sp+0x27,1))boundary(&h,K(a708f3c));
            }
            x[26]=0;
            x[0]=rd(&h,K(a709008),*sp+0x28,8);
            if(x[0])boundary(&h,K(a709010));
            x[0]=rd(&h,K(a709014),*sp+0x38,8);
            if(x[0])boundary(&h,K(a70901c));
        }
        x[0]=x[26];
        restore_frame(&h,K(a709024),*sp+0x40,x);
        *sp+=0xa0;
    }else boundary(&h,entry);
    r->value=x[0];
    r->stop=x[30];
    r->returned=1;
    return 0;
}

static void run(H*h,U entry){
 U*s=h->x;
 if(entry==K(a708c8c)){outer_start(h);return;}
 if(entry==K(a708cd4)||entry==K(a708f3c)){outer_source(h,entry);return;}
 if(entry==K(a708eec)){
  h->r->value=length(h,s[23])+1;
  h->r->params=s[26]+0x148;
  h->r->stop=K(a8163b4);
  return;
 }
 if(entry==K(a708f08)){
  h->r->source_inode=rd(h,K(a708f10),h->sp+0x18,8);
  h->r->params=s[28];
  h->r->stop=K(a816844);
  return;
 }
 if(entry==K(a708f28)){
  zero(h,K(a708f34),s[26]+0x108,32);
  wr(h,K(a708f38),s[26]+0x128,8,s[26]+0x120);
  outer_source(h,K(a708f3c));
  return;
 }
 if(entry==K(a708db0)){outer_call(h);return;}
 if(entry==K(a7090b4))s[30]=K(a7090b8);
 if(entry==K(a7090b4)||entry==K(85ed4c4)){alloc_scratch(h,s[0]);return;}
 if(entry==K(a7090c4)){
  wr(h,entry,h->sp+0x68,8,s[23]);
  h->r->stop=K(a7090c8);
  return;
 }
 if(entry==K(a79e6dc)){build_attribute_key(h);return;}
 if(entry==K(a79e76c)){attribute_result(h);return;}
 if(entry==K(a709694)){resource_data(h);return;}
 if(entry==K(a709750)){stream_attached(h);return;}
 if(entry==K(a70949c)){link_resource_vnode(h);return;}
 if(entry==K(81a9158)){publish_vnode(h);return;}
 if(entry==K(a70938c)){select_resource_name(h);return;}
 if(entry==K(a709414)){resource_params(h);return;}
 if(entry==K(a709054)){
  h->sp-=0x210;s[29]=h->sp+0x200;
  s[21]=s[7];s[23]=s[6];s[19]=s[5];s[22]=s[4];s[27]=s[3];
  wr(h,K(a70908c),h->sp+0x80,8,s[2]);s[25]=s[1];s[20]=s[0];
  s[28]=rd(h,K(a709098),s[29]+0x20,8);s[26]=h->sp+0xf0;h->r->params=s[26];
  wr(h,K(a7090a0),s[29]-0x68,8,0);zero(h,K(a7090a8),s[26]+0x80,32);zero(h,K(a7090ac),s[26]+0x60,32);
  alloc_scratch(h,0x400);return;
 }
 if(entry!=K(a7090b8))stop(h,4,entry,entry,0);
 U sp=h->sp,fp=s[29],scratch=s[0],volume=s[20],source=s[25],node;h->r->params=s[26];
 s[24]=scratch;wr(h,K(a7090c4),sp+0x68,8,s[23]);
 if(scratch)add(h,K(a7090d0),K(ae14de0),8,0x400);
 else {add(h,K(a7090e4),K(ae14d50),4,1);wr(h,K(a7090f0),K(ae14d58),8,0x400);}
 wr(h,K(a7090f8),sp+0x140,8,0);wr(h,K(a709100),sp+0x4c,4,(uint32_t)s[21]!=0);
 zero(h,K(a709108),s[26]+0x30,32);zero(h,K(a70910c),s[26]+0x20,16);
 zero(h,K(a709110),sp+0xf0,32);zero(h,K(a709114),sp+0xd0,32);zero(h,K(a709118),sp+0xc0,16);zero(h,K(a70911c),sp+0xb0,16);
 wr(h,K(a709120),sp+0x50,8,s[28]);wr(h,K(a709124),s[28],1,0);
 node=rd(h,K(a709128),s[27],8);h->r->node=node;
 U empty=rd(h,K(a70912c),s[22],8);pair(h,K(a709130),sp+0xa0,empty,0);
 unsigned cached=cached_inode(h,0,volume,source,sp+0xa8);
 s[23]=1;
 if(!cached)cached=cached_inode(h,1,volume,source,sp+0xa8);
 if(!cached){U inode=rd(h,K(81d10b4),source+0xe0,8);wr(h,K(a709178),sp+0xa8,8,inode);}
 wr(h,K(a70917c),sp+0x64,4,cached);wr(h,K(a709180),sp+0x58,8,source);
 U context=rd(h,K(a709184),fp+0x18,8);
 wr(h,K(a709188),node+8,8,s[19]);wr(h,K(a70918c),node+0x40,8,0);
 U inode=rd(h,K(a709190),sp+0xa8,8);h->r->source_inode=inode;
 U bits=rd(h,K(a709194),inode+0x88,2);wr(h,K(a7091a4),node+0x88,2,0x8000|(bits&0xfff));
 bits=rd(h,K(a7091a8),inode+0x7c,4);wr(h,K(a7091b0),node+0x7c,4,bits&UINT32_C(0xffffffdf));
 wr(h,K(a7091b4),node+0x70,4,1);bits=rd(h,K(a7091b8),inode+0x28,4);wr(h,K(a7091bc),node+0x28,4,bits);
 wr(h,K(a7091c0),node+0x68,8,0x8000);U old=rd(h,K(a7091c4),node+0x98,8),flags=old|0x1080000;
 wr(h,K(a7091d0),node+0x98,8,flags);
 bits=rd(h,K(a7091d4),inode+0x9d,1);if(bits&0x40){flags=old|UINT64_C(0x400001080000);wr(h,K(a7091e8),node+0x98,8,flags);}
 U p=rd(h,K(a7091f0),K(7f64f38),8),credential=rd(h,K(a7091f4),p,8);
 if(credential!=context){U name=rd(h,K(a709204),sp+0x80,8);U a[8]={context,inode,name,0};pending(h,K(a70920c),K(a734868),K(a709210),15,a);}
 flags|=UINT64_C(0x20000000000);wr(h,K(a70921c),node+0x98,8,flags);
 wr(h,K(a709220),node+0xe0,8,0);zero(h,K(a709224),node+0xf8,16);
 if((uint32_t)s[21]){U owner=rd(h,K(a70922c),volume+0x2008,8),thread=mrs(h,K(815b5a4),UINT64_C(0xd538d080));
  s[23]=owner;
  if(owner!=thread){U a[8]={volume+0x1ff8};pending(h,K(a709244),K(802dcbc),K(a709248),1,a);}}
 wr(h,K(a70924c),sp+0x70,8,inode+0xa0);lock_inode(h,inode+0xa0,K(a709254));
 bits=rd(h,K(a709254),inode+0x68,8)&0x23000;U current=rd(h,K(a709260),node+0x68,8);
 bits|=current;wr(h,K(a709268),node+0x68,8,bits);
 bits|=rd(h,K(a70926c),inode+0x68,8)&8;U mode=rd(h,K(a709278),inode+0x74,4);
 wr(h,K(a70927c),node+0x74,4,mode);wr(h,K(a709280),node+0x68,8,bits);
 bits=rd(h,K(a709284),inode+0x98,1);wr(h,K(a709288),sp+0x78,8,scratch);
 if(bits&0x10)stop(h,4,K(a709308),K(a709308),0);
 wr(h,K(a709290),sp+0x40,8,s[27]);s[24]=rd(h,K(a709294),fp+0x10,4);
 s[25]=inode;s[28]=node;
 U tree=rd(h,K(a70929c),volume+0xf8,8),name=rd(h,K(a7092ac),sp+0x80,8);
 metadata(h,volume,s[19],tree,inode+0xb8,name,fp-0x68);
}
/* Keep the register file outside the setjmp frame across allocator returns. */
static void key_step(H *h,U pc){
 if(!setjmp(h->j))run(h,pc);
}
int apfs_resource_key_continue(const mapper_bus *bus,U x[31],U *sp,apfs_vnode_prepare_result *out){
 if(!out||!x||!sp||out->stop!=K(a7090b4)||out->status)return 4;
 H h={.b=bus,.r=out,.sp=*sp,.profile=15,.joined=1};
 memcpy(h.x,x,sizeof(h.x));
 const U steps[]={K(a7090b4),K(a7090b8),K(a79e6dc)};
 for(unsigned i=0;i<3;i++){
  out->returned=0;
  key_step(&h,steps[i]);
  if(out->status)return (int)out->status;
  if(i<2){
   if(!out->returned||out->stop!=steps[i+1])return (int)(out->status=4);
   h.x[0]=out->value;
   h.x[30]=out->stop;
  }
 }
 memcpy(x,h.x,sizeof(h.x));
 *sp=h.sp;
 return 0;
}
int apfs_vnode_prepare_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,apfs_vnode_prepare_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(x)memcpy(h.x,x,sizeof(h.x));
 if(!setjmp(h.j)){
  if(!x)stop(&h,4,entry,entry,0);
  if(profile!=7 && !(profile==15 && (entry==K(a7090b4)||entry==K(a7090b8)||
                                    entry==K(a79e6dc)||entry==K(85ed4c4))))
   stop(&h,3,entry,profile,0);
  run(&h,entry);
 }
 (void)ret;return(int)r->status;
}
