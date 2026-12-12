#include "vnode_publish.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_vnode_publish_result*r;jmp_buf j;} S;
static _Noreturn void stop(S*s,unsigned status,U pc,U a,U n){s->r->status=status;s->r->stop=pc;s->r->missing=a;s->r->width=n;longjmp(s->j,1);}
static U rd(S*s,U pc,U a,unsigned n){U v=0;if(!s->b||!s->b->read||!s->b->read(s->b->opaque,pc,a,n,&v))stop(s,1,pc,a,n);s->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void wr(S*s,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!s->b||!s->b->write||!s->b->write(s->b->opaque,pc,a,n,v))stop(s,2,pc,a,n);s->r->writes++;}
int vfs_vnode_publish_reference(const mapper_bus*b,const U x[31],U sp,vfs_vnode_publish_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));S s={.b=b,.r=r};if(setjmp(s.j))return(int)r->status;
 U vp=x[21],p=rd(&s,K(81a3f7c),sp+0x60,8);r->vnode=vp;r->parameters=p;
 (void)rd(&s,K(81a3f80),p+0x18,8);(void)rd(&s,K(81a3f84),p+0x48,8);
 r->vector=rd(&s,K(81a3f88),p+0x28,8);wr(&s,K(81a3f8c),vp+0xd0,8,r->vector);
 U type=rd(&s,K(81a3f90),p+8,4);wr(&s,K(81a3f94),vp+0x70,2,type);
 U fsnode=rd(&s,K(81a3f98),p+0x20,8);wr(&s,K(81a3f9c),vp+0xe0,8,fsnode);
 r->stop=K(81a3fa0);r->reached_boundary=1;return 0;
}
