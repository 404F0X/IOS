/* Public10063.141.1 bsd/vfs/vfs_subr.c:6333..6459,6632..6759.
 * Exact target21G93 words determine offsets, access order and LSE effects. */
#include "vnode_reference.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_vnode_reference_result*r;unsigned profile;
 service_table_invoke_fn invoke;void*opaque;jmp_buf j;} S;
static _Noreturn void halt(S*s,unsigned status,U pc,U a,U n){s->r->status=status;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->j,1);}
static _Noreturn void boundary(S*s,U pc){halt(s,4,pc,pc,0);}
static U get(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))halt(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(n*8))-1);}
static void put(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))halt(s,2,pc,a,n);s->r->writes++;}
static U thread(S*s,U pc,U word){U v=0;if(!s->b||!s->b->action||!s->b->action(s->b->opaque,8,pc,word,&v))halt(s,3,pc,word,0);s->r->actions++;s->r->thread=v;return v;}
static U cas(S*s,U pc,U word,U a,U expected,U desired,unsigned n){
 if(s->profile!=1)halt(s,3,pc,word,n);
 U old=get(s,pc,a,n);put(s,pc,a,n,old==expected?desired:old);return old;
}
static U add32(S*s,U pc,U word,U a,uint32_t delta){
 if(s->profile!=1)halt(s,3,pc,word,4);
 U old=get(s,pc,a,4);put(s,pc,a,4,(uint32_t)(old+delta));return old;
}
static void call(S*s,U pc,U target,const U a[8],unsigned mask){
 service_table_call*c=&s->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,a,8*sizeof(U));
 service_table_callee_result v={.status=4,.stop=target,.missing=target};if(s->invoke)s->invoke(s->opaque,c,&v);
 if(v.status||!v.returned)halt(s,v.status?v.status:4,v.stop,v.missing,v.width);
 memset(c,0,sizeof(*c));
}
static void unlock(S*s,U node,U th,U observed,U ret){
 vm_page_release_result r;vm_page_release_unlock_reference(s->b,node,th,observed,ret,s->profile,s->invoke,s->opaque,&r);
 s->r->reads+=r.reads;s->r->writes+=r.writes;s->r->actions+=r.actions;
 if(r.status||!r.returned){s->r->pending=r.pending;halt(s,r.status?r.status:4,r.stop,r.missing,r.width);}
}
static U current_context(S*s){
 U th=thread(s,K(8090b00),UINT64_C(0xd538d080)),ctx=get(s,K(8090b04),th+0x3e0,8);
 U low=get(s,K(8090b14),K(79d3ac0),8),high=get(s,K(8090b14),K(79d3ac8),8);
 if(low>ctx||ctx>=high)goto invalid;
 U reciprocal=get(s,K(8090b28),K(79d8850),4);
 if((uint32_t)((0x4000-(ctx&0x3fff))*reciprocal)>=reciprocal)goto invalid;
 U table=get(s,K(8090b4c),K(79d3b18),8),index=(ctx>>14)&UINT64_C(0xffffffff);
 if((get(s,K(8090b54),table+index*16,2)&0x3ff)!=3)goto invalid;
 if(get(s,K(8090b64),ctx,8)!=th){U a[8]={th,ctx};call(s,K(8090b84),K(87332fc),a,3);boundary(s,K(8090b88));}
 return ctx;
invalid:{U a[8]={3,ctx};call(s,K(8090b80),K(8733088),a,3);boundary(s,K(8090b84));}
}
static void acquire(S*s,U node,unsigned pager,U*th){
 U pc=pager?K(81a8f94):K(81a50f0),word=pager?UINT64_C(0xd538d081):UINT64_C(0xd538d093);
 *th=thread(s,pc,word);
 U token=get(s,pager?K(81a8f98):K(81a50f4),*th+0x4a0,4);
 U depth=get(s,pager?K(81a8f9c):K(81a50f8),*th+0x1a8,4);
 put(s,pager?K(81a8fa4):K(81a5100),*th+0x1a8,4,(uint32_t)(depth+1));
 U old=cas(s,pager?K(81a8fb0):K(81a510c),pager?UINT64_C(0xc8e87d49):UINT64_C(0xc8e87ec9),node+8,0,token|0x30000000,8);
 if(old){U a[8]={node,*th,1};call(s,pager?K(81a9008):K(81a5160),K(802bd98),a,7);}
}
static void getwithref(S*s,U node){
 U th;acquire(s,node,0,&th);
 (void)thread(s,K(819dfac),UINT64_C(0xd538d096));
 if(get(s,K(819dfd8),node+0x58,2)&7)boundary(s,K(819e000));
 uint32_t hits=(uint32_t)get(s,K(819e0d8),node+0x5b,1)+1;
 put(s,K(819e0e4),node+0x5b,1,hits);
 if((hits&255)>24)boundary(s,K(819e104));
 if((get(s,K(819e0f0),node+0x57,1)&4)&&(hits&255)>=6)boundary(s,K(819e104));
 U count=get(s,K(819e15c),node+0x64,4);s->r->iocount=(uint32_t)(count+1);put(s,K(819e164),node+0x64,4,s->r->iocount);
 U token=get(s,K(81a512c),th+0x4a0,4),old=cas(s,K(81a5134),UINT64_C(0x88a2fedf),node+8,token,0,4);
 if(old!=token)unlock(s,node,th,old,K(81a5174));
}
static void drop_hold(S*s,U node){
 U holds=add32(s,K(819e1d8),UINT64_C(0xb8290114),node+0xb4,UINT32_MAX);
 s->r->holds=(uint32_t)(holds-1);
 if((int32_t)holds<=0)boundary(s,K(819e490));
 U level=get(s,K(819e1e8),K(abed448),4);
 if(level&&holds==1&&(get(s,K(819e1f8),node+0x57,1)&1)&&(get(s,K(819e200),node+0x58,2)&16))boundary(s,K(819e234));
}
static void drop_and_unlock(S*s,U node){
 drop_hold(s,node);
 U th=thread(s,K(819e20c),UINT64_C(0xd538d081));
 U token=get(s,K(819e264),th+0x4a0,4),old=cas(s,K(819e26c),UINT64_C(0x88a2fd1f),node+8,token,0,4);
 if(old!=token)unlock(s,node,th,old,K(819e35c));
}
static void put_pager(S*s,U node){
 U th;acquire(s,node,1,&th);
 U holds=add32(s,K(81a8fc4),UINT64_C(0xb8290108),node+0xb4,1);
 if(holds==UINT32_C(0x7fffffff))boundary(s,K(81a9010));
 current_context(s);
 U count=get(s,K(819e584),node+0x64,4);
 if((int32_t)count<1)boundary(s,K(819e800));
 (void)thread(s,K(819e59c),UINT64_C(0xd538d097));
 U use=get(s,K(819e5a0),node+0x60,4);
 if((int32_t)use<=0&&(int32_t)count<=1)boundary(s,K(819e5b0));
 s->r->iocount=(uint32_t)(count-1);put(s,K(819e67c),node+0x64,4,s->r->iocount);
 U flags=get(s,K(819e680),node+0x58,2);
 if((flags&3)&&(uint32_t)count<=2)boundary(s,K(819e748));
 drop_and_unlock(s,node);
}
int vfs_vnode_drop_locked(const mapper_bus *bus,U vnode,U ret,vfs_vnode_reference_result *out){
    if(!out)return 4;
    memset(out,0,sizeof(*out));
    out->vnode=vnode;
    S state={.b=bus,.r=out,.profile=1};
    if(setjmp(state.j))return (int)out->status;
    drop_hold(&state,vnode);
    out->value=vnode;
    out->returned=1;
    out->stop=ret;
    return 0;
}
int vfs_vnode_reference(const mapper_bus*b,U entry,U vnode,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,vfs_vnode_reference_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));r->vnode=vnode;S s={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};
 if(setjmp(s.j))return(int)r->status;
 U value=0;
 if(entry==K(81a50d4))getwithref(&s,vnode);
 else if(entry==K(81a8f78))put_pager(&s,vnode);
 else if(entry==K(819e1b4))drop_and_unlock(&s,vnode);
 else if(entry==K(8090af4))value=current_context(&s);
 else boundary(&s,entry);
 r->value=value;r->stop=ret;r->returned=1;return 0;
}
