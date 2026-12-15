/* 21G93 vnode_pager_deallocate -> vnode_pager_deallocate_callback ->
 * ubc_info_free. Public XNU10063.141.1 bsd/kern/ubc_subr.c:1206 and
 * bsd/vfs/vfs_subr.c; target words fix all offsets and LSE bus beats.
 * Stop at the actual bzero call before the stock zone release. */
#include "vnode_cleanup.h"
#include "page_release.h"
#include <setjmp.h>
#include <string.h>

typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct { const mapper_bus *b; apfs_release_result *r; jmp_buf j; } H;
static _Noreturn void halt(H*h,unsigned status,U pc,U a,U n) {
    h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;
    longjmp(h->j,1);
}
static _Noreturn void boundary(H*h,U pc) {halt(h,4,pc,pc,0);}
static U rd(H*h,U pc,U a,unsigned n) {
    U v=0;
    if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))
        halt(h,1,pc,a,n);
    h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);
}
static void wr(H*h,U pc,U a,unsigned n,U v) {
    if(n<8)v&=(UINT64_C(1)<<(8*n))-1;
    if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))
        halt(h,2,pc,a,n);
    h->r->writes++;
}
static U mrs(H*h,U pc,U word) {
    U v=0;
    if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))
        halt(h,3,pc,word,0);
    h->r->actions++;return v;
}
static void pending(H*h,U pc,U target,U ret,U mask,U a0,U a1,U a2) {
    h->r->pending=(service_table_call){.pc=pc,.target=target,.return_pc=ret,
        .defined_argument_mask=mask,.arguments={a0,a1,a2}};
}
static _Noreturn void call(H*h,U pc,U target,U ret,U mask,U a0,U a1,U a2) {
    pending(h,pc,target,ret,mask,a0,a1,a2);boundary(h,target);
}
static U cas(H*h,U pc,U a,U expected,U desired,unsigned n) {
    U old=rd(h,pc,a,n);wr(h,pc,a,n,old==expected?desired:old);return old;
}
static void unlock(H*h,U node,U th,U observed,U pc,U ret) {
    service_table_call outer=h->r->pending;
    pending(h,pc,K(802ca00),ret,7,node,th,observed);
    vm_page_release_result child;
    vm_page_release_unlock_reference(h->b,node,th,observed,ret,1,NULL,NULL,&child);
    h->r->reads+=child.reads;h->r->writes+=child.writes;h->r->actions+=child.actions;
    if(child.status||!child.returned) {
        if(child.pending.target)h->r->pending=child.pending;
        halt(h,child.status?child.status:4,child.stop,child.missing,child.width);
    }
    h->r->pending=outer;
}

static _Noreturn void ubc_free(H*h,U ubc,U sp) {
    /* Canary is persistent input; its saved private-stack copy is excluded. */
    (void)rd(h,K(84aef08),K(ab4d000),8);
    U cred=rd(h,K(84aef10),ubc+0x18,8);
    if(cred+1>=2)
        call(h,K(84aef28),K(84246a0),K(84aef2c),1,sp-0x170,0,0);
    pending(h,K(84aef38),K(8197f54),K(84aef3c),1,ubc,0,0);
    /* cluster_release's empty inventory path. Nonempty inventories retain
     * the precise first instruction requiring their separate implementation. */
    if(rd(h,K(8197f74),ubc+0x38,8))boundary(h,K(8197f7c));
    if(rd(h,K(8198014),ubc+0x30,8))boundary(h,K(819801c));
    pending(h,K(81a88b8),K(84aeed8),K(80aad50),1,ubc,0,0);
    U cs=rd(h,K(84aef40),ubc+0x50,8);
    if(cs)boundary(h,K(84aef58));
    U mocs=rd(h,K(84af08c),ubc+0x58,8);
    if(mocs) {
        U size=rd(h,K(84af0a4),ubc+0x60,8);
        wr(h,K(84af0a8),ubc+0x58,8,0);
        call(h,K(84af0b8),K(80271b4),K(84af0bc),7,K(7ad5e60),mocs,size);
    }
    wr(h,K(84af0c0),ubc+0x50,8,0);
    U view=rd(h,K(84af0c8),K(7a852a8),8);
    U zone=rd(h,K(84af0cc),view,8);
    (void)rd(h,K(84af0cc),view+8,8);
    U size=rd(h,K(84af0d0),zone+0x34,2);
    call(h,K(84af0dc),K(7fc0c00),K(84af0e0),3,ubc,size,0);
}
static void vnode_drop(H*h,U node,U sp) {
    U th=mrs(h,K(81a87e4),UINT64_C(0xd538d093));
    U token=rd(h,K(81a87e8),th+0x4a0,4);
    U depth=rd(h,K(81a87ec),th+0x1a8,4);
    wr(h,K(81a87f4),th+0x1a8,4,(uint32_t)(depth+1));
    U old=cas(h,K(81a8800),node+8,0,token|UINT64_C(0x30000000),8);
    if(old)call(h,K(81a88c8),K(802bd98),K(81a88cc),7,node,th,1);
    U flags=rd(h,K(81a880c),node+0x58,2);
    wr(h,K(81a8814),node+0x58,2,flags&UINT32_C(0xffffdfff));
    if(rd(h,K(81a8818),node+0x60,4)) {
        token=rd(h,K(81a8820),th+0x4a0,4);
        old=cas(h,K(81a882c),node+8,token,0,4);
        if(old!=token)unlock(h,node,th,old,K(81a88e8),K(81a88ec));
        call(h,K(81a883c),K(84afeec),K(81a8840),1,node,0,0);
    }
    /* Software opaque-PAC ABI: authenticated pointers retain their address. */
    U ubc=rd(h,K(81a8868),node+0x78,8);
    wr(h,K(81a8888),node+0x78,8,0);
    token=rd(h,K(81a888c),th+0x4a0,4);
    old=cas(h,K(81a8898),node+8,token,0,4);
    if(old!=token)unlock(h,node,th,old,K(81a88d8),K(81a88dc));
    pending(h,K(81a88b8),K(84aeed8),K(80aad50),1,ubc,0,0);
    ubc_free(h,ubc,sp);
}
int vnode_pager_drop_reference(const mapper_bus*b,U pager,U sp,U ret,
                               apfs_release_result*r) {
    if(!r)return 4;
    memset(r,0,sizeof(*r));H h={.b=b,.r=r};
    if(setjmp(h.j))return (int)r->status;
    U old=rd(&h,K(80aad1c),pager+4,4);
    wr(&h,K(80aad1c),pager+4,4,(uint32_t)(old-1));
    if(!old)call(&h,K(80aad3c),K(8738108),K(80aad40),1,pager+4,0,0);
    if(old==1) {
        (void)rd(&h,K(80aad40),pager+4,4);
        U node=rd(&h,K(80aad44),pager+0x18,8);
        if(node) {
            pending(&h,K(80aad4c),K(81a87c8),K(80aad50),1,node,0,0);
            vnode_drop(&h,node,sp);
        }
        U view=rd(&h,K(80aad54),K(79d6500),8);
        U zone=rd(&h,K(80aad58),view,8);
        (void)rd(&h,K(80aad58),view+8,8);
        U size=rd(&h,K(80aad5c),zone+0x34,2);
        call(&h,K(80aad68),K(7fc0c00),K(80aad6c),3,pager,size,0);
    }
    r->value=pager+4;r->returned=1;r->stop=ret;return 0;
}
