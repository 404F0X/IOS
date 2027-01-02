/* Algorithm: sptm_startup_memory/shared_export.c; exact scratch registers,
 * widths and ordered beat PCs bound to T8132 21G93/101 original words. */
#include "sptm_shared_export_relocated.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
typedef struct {const mapper_bus*b;U base;sptm_shared_export_result*r;
 sptm_boot_allocate_state s;jmp_buf fault;} H;
#define S(off) (h->base+UINT64_C(0x##off))
static void halt(H*h,unsigned status,U pc,U a,unsigned n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n==8?v:v&((UINT64_C(1)<<(8*n))-1);}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void set(H*h,unsigned i,U v){h->s.x[i]=v;h->s.known_mask|=UINT64_C(1)<<i;}
static U reg(H*h,unsigned i,U pc){if(!(h->s.known_mask>>i&1))halt(h,4,pc,pc,0);return h->s.x[i];}
static void export_suffix(H*h){
 U*x=h->s.x;
 set(h,9,S(58000));set(h,9,get(h,S(76028),x[9]+0x220,1));put(h,S(7602c),reg(h,8,S(7602c))+0x68,1,x[9]);
 set(h,9,get(h,S(76034),S(59328),4));put(h,S(76038),x[8]+0x10,4,x[9]);
 set(h,9,S(9c020));put(h,S(76044),x[8]+0x70,8,x[9]);put(h,S(76048),x[8]+0x6c,4,0);
 set(h,9,3);put(h,S(76050),x[8]+0x78,4,x[9]);
 set(h,9,S(a5a58));set(h,10,S(a5a60));put(h,S(76064),x[8]+0x80,8,x[9]);put(h,S(76064),x[8]+0x88,8,x[10]);
 set(h,9,get(h,S(76068),reg(h,20,S(76068))+0xb40,8));set(h,10,get(h,S(76070),S(5bb48),8));
 h->r->physical_begin=x[9];h->r->physical_end=x[10];put(h,S(76074),x[8]+0x90,8,x[9]);put(h,S(76074),x[8]+0x98,8,x[10]);
 set(h,9,get(h,S(76078),reg(h,19,S(76078))+0x228,8));set(h,10,get(h,S(76080),S(a5e20),8));put(h,S(76084),x[8]+0xa0,8,x[9]);put(h,S(76084),x[8]+0xa8,8,x[10]);
 set(h,9,get(h,S(7608c),S(5bb30),8));set(h,10,get(h,S(76094),S(594e0),8));
 h->r->root=x[9];h->r->dense=x[10];put(h,S(76098),x[8]+0xb0,8,x[9]);put(h,S(76098),x[8]+0xb8,8,x[10]);
 set(h,9,S(5c758));set(h,10,get(h,S(760a8),S(594c8),4));put(h,S(760ac),x[8]+0xd0,4,x[10]);
 set(h,10,get(h,S(760b4),S(594d0),8));set(h,11,get(h,S(760bc),S(59130),8));put(h,S(760c0),x[8]+0xd8,8,x[10]);put(h,S(760c0),x[8]+0xe0,8,x[11]);
 set(h,10,get(h,S(760c8),S(59138),4));put(h,S(760cc),x[8]+0xe8,4,x[10]);
 set(h,10,S(9c014));put(h,S(760d8),x[8]+0xc0,8,x[9]);put(h,S(760d8),x[8]+0xc8,8,0);
 set(h,9,S(59280));put(h,S(760e4),x[8]+0xf0,8,x[10]);put(h,S(760e4),x[8]+0xf8,8,x[9]);
 set(h,9,10);put(h,S(760ec),x[8]+0x100,4,x[9]);h->r->stop=S(760f0);
}
int vm_sptm_shared_export_state_at_reference(const mapper_bus*b,U base,U entry,
 const sptm_boot_allocate_state*in,unsigned profile,sptm_shared_export_result*r,sptm_boot_allocate_state*out){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.base=base,.r=r};if(in)h.s=*in;
 if(!setjmp(h.fault)){if(!in||entry!=base+0x76024)halt(&h,4,entry,entry,0);if(profile!=8)halt(&h,3,entry,profile,0);export_suffix(&h);}
 if(out){*out=h.s;}return(int)r->status;
}
