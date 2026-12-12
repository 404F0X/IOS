/* Real KC publication and Mach-O relocation on one caller-owned image Bus. */
#include "kernel_collection.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;kernel_collection_result*r;U x[31],sp,ret;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void finish(H*h,U value,U stop){h->r->value=value;h->r->stop=stop;h->r->returned=1;}
static void setter(H*h){
 U sp=h->sp-0x20,kind=(unsigned)h->x[0],mh=h->x[1],slide=h->x[2];pair(h,K(a8c8c0c),sp+0x10,h->x[29],h->x[30]);
 if((unsigned)(kind-1)>=3){pair(h,K(a8c8cb4),sp,K(70af990),0x48);service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=K(a8c8cc0),.target=K(872d078),.return_pc=K(a8c8cc4),.defined_argument_mask=1};c->arguments[0]=K(70af979);service_table_callee_result r={.status=4,.stop=K(872d078),.missing=K(872d078)};if(h->invoke)h->invoke(h->opaque,c,&r);halt(h,r.status?r.status:4,r.stop,r.missing,r.width);}
 U index=get(h,K(a8c8c28),K(70305d8)+(kind-1)*8,8);put(h,K(a8c8c38),K(7ad5400)+index*8,8,mh);put(h,K(a8c8c44),K(7ad5420)+index*8,8,slide);
 h->r->header=mh;h->r->slide=slide;U n=get(h,K(a8c8c48),mh+0x10,4),lc=mh+0x20,lowest=UINT64_MAX;
 while(n){if(get(h,K(a8c8c6c),lc,4)==0x19){U v=get(h,K(a8c8c78),lc+0x18,8);if(v<lowest)lowest=v;}lc+=get(h,K(a8c8c5c),lc+4,4);n--;}
 h->r->base=lowest+slide;put(h,K(a8c8c98),K(7ad5440)+index*8,8,h->r->base);(void)get(h,K(a8c8c9c),sp+0x10,8);U lr=get(h,K(a8c8c9c),sp+0x18,8);finish(h,h->x[0],lr);
}
/* Inline strcmp paths retain the real short-circuit bytes and constant loads. */
static unsigned linkedit(H*h,U lc,unsigned child){
 static const unsigned outer_pc[]={0xa8c89a4,0xa8c89b4,0xa8c89c4,0xa8c89d4,0xa8c89e4,0xa8c89f4,0xa8c8a04,0xa8c8a14,0xa8c8a24,0xa8c8a34,0xa8c8a44};
 static const unsigned child_pc[]={0xa8c86cc,0xa8c86dc,0xa8c86ec,0xa8c86fc,0xa8c870c,0xa8c871c,0xa8c872c,0xa8c873c,0xa8c874c,0xa8c875c,0xa8c876c};
 const unsigned*pcs=child?child_pc:outer_pc;const char*name="__LINKEDIT";for(unsigned j=0;j<11;j++){U ch=get(h,UINT64_C(0xfffffe0000000000)+pcs[j],lc+8+j,1);if(!ch||j==10)return ch==get(h,child?K(a8c87c4):K(a8c8ad8),K(709d1d5)+j,1);if(ch!=(unsigned char)name[j])return 0;}return 0;
}
static void child(H*h,U mh,U adj,U incoming_sp,U x19,U x20){
 U sp=incoming_sp-16;pair(h,K(a8c8624),sp,x20,x19);U n=get(h,K(a8c8628),mh+0x10,4),sym=0,le=0,lc=mh+0x20;unsigned i=0;
 while(n&&i<n){U cmd=get(h,K(a8c86b8),lc,4);if(cmd==2)sym=lc;else if(cmd==0x19){if(linkedit(h,lc,1))le=lc;U va=get(h,K(a8c87d8),lc+0x18,8);put(h,K(a8c87e0),lc+0x18,8,va+adj);U ns=get(h,K(a8c87e4),lc+0x40,4);for(U j=0;j<ns;j++){U a=lc+0x68+j*0x50,v=get(h,K(a8c87f4),a,8);put(h,K(a8c87fc),a,8,v+adj);ns=get(h,K(a8c8804),lc+0x40,4);}}
  i++;lc+=get(h,K(a8c86a4),lc+4,4);n=get(h,K(a8c86ac),mh+0x10,4);
 }
 if(sym&&le){U count=get(h,K(a8c8820),sym+0xc,4);if(count){U va=get(h,K(a8c882c),le+0x18,8),off=get(h,K(a8c8830),sym+8,4),file=get(h,K(a8c8834),le+0x28,8),p=va+off-file+8;for(U j=0;j<count;j++,p+=16){if(get(h,K(a8c8858),p-4,1)>0x1f)continue;U value=get(h,K(a8c8864),p,8);put(h,K(a8c886c),p,8,value+adj);count=get(h,K(a8c8870),sym+0xc,4);}}}
 (void)get(h,K(a8c8878),sp,8);(void)get(h,K(a8c8878),sp+8,8);h->r->members++;
}
static void adjust(H*h){
 U sp=h->sp-0xa0,mh=h->x[0],adj=h->x[1],pageable=h->x[2];
 for(unsigned j=0;j<5;j++)pair(h,K(a8c8888)+j*4,sp+0x40+j*16,h->x[28-j*2],h->x[27-j*2]);
 pair(h,K(a8c889c),sp+0x90,h->x[29],h->x[30]);
 pair(h,K(a8c88a4),sp+0x20,h->x[6],h->x[7]);pair(h,K(a8c88a8),sp+0x10,h->x[4],h->x[5]);put(h,K(a8c88ac),sp+8,8,h->x[3]);
 U n=get(h,K(a8c88b0),mh+0x10,4),lc=mh+0x20,lo=UINT64_MAX,hi=0,nle=0,rolo=UINT64_MAX,rohi=0,rxlo=UINT64_MAX,rxhi=0;unsigned i=0;
 if(n)put(h,K(a8c88f0),sp+0x30,8,mh);
 while(n&&i<n){U cmd=get(h,K(a8c891c),lc,4);if(cmd==0x80000035){if(!(pageable&1)){U cmh=get(h,K(a8c8934),lc+8,8)+adj;put(h,K(a8c8938),sp+0x38,8,rolo);child(h,cmh,adj,sp,pageable,nle);(void)get(h,K(a8c8950),sp+0x30,8);rolo=get(h,K(a8c8950),sp+0x38,8);}U va=get(h,K(a8c88f8),lc+8,8);put(h,K(a8c8900),lc+8,8,va+adj);}
 else if(cmd==0x19){U va=get(h,K(a8c8958),lc+0x18,8)+adj;put(h,K(a8c8960),lc+0x18,8,va);U ns=get(h,K(a8c8964),lc+0x40,4);for(U j=0;j<ns;j++){U a=lc+0x68+j*0x50,v=get(h,K(a8c8974),a,8);put(h,K(a8c897c),a,8,v+adj);ns=get(h,K(a8c8984),lc+0x40,4);}
  U size=get(h,K(a8c8990),lc+0x20,8);if(size){va=get(h,K(a8c8998),lc+0x18,8);if(va<lo)lo=va;unsigned le=linkedit(h,lc,0);U end=va+size;if(end>hi){hi=end;if(!le)nle=end;}U prot=get(h,K(a8c8b10),lc+0x38,4);if(!(prot&2)&&!le){if(va<rolo)rolo=va;if(end>rohi)rohi=end;if(prot&4){if(va<rxlo&&(rxlo<=end||rxlo==UINT64_MAX))rxlo=va;if(end>rxhi&&(rxhi>=va||!rxhi))rxhi=end;}}}}
 i++;lc+=get(h,K(a8c8908),lc+4,4);n=get(h,K(a8c8910),mh+0x10,4);
 }
 U p=get(h,K(a8c8b94),sp+8,8);if(p)put(h,K(a8c8b9c),p,8,lo);U prolo=get(h,K(a8c8ba0),sp+0x18,8),prohi=get(h,K(a8c8ba0),sp+0x20,8),phi=get(h,K(a8c8ba4),sp+0x10,8);if(phi)put(h,K(a8c8bac),phi,8,hi);if(prolo)put(h,K(a8c8bb4),prolo,8,rolo);
 U prxhi=get(h,K(a8c8bb8),h->sp,8);if(prohi)put(h,K(a8c8bc0),prohi,8,rohi);U pnle=get(h,K(a8c8bc4),h->sp+8,8),prxlo=get(h,K(a8c8bc8),sp+0x28,8);if(prxlo)put(h,K(a8c8bd0),prxlo,8,rxlo);if(prxhi)put(h,K(a8c8bd8),prxhi,8,rxhi);if(pnle)put(h,K(a8c8be0),pnle,8,nle);
 U lr=0;for(unsigned j=0;j<6;j++){U a=sp+0x90-j*16;(void)get(h,K(a8c8be4)+j*4,a,8);U v=get(h,K(a8c8be4)+j*4,a+8,8);if(!j)lr=v;}
 h->r->header=mh;h->r->slide=adj;h->r->lowest=lo;h->r->highest=hi;h->r->lowest_ro=rolo;h->r->highest_ro=rohi;finish(h,rolo,lr);
}
int vm_kernel_collection_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,kernel_collection_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.ret=ret,.profile=profile,.invoke=invoke,.opaque=opaque};if(x)memcpy(h.x,x,sizeof(h.x));
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,entry,profile,0);if(entry==K(a8c8c04))setter(&h);else if(entry==K(a8c8880))adjust(&h);else if(entry==K(a8c8620)){child(&h,h.x[0],h.x[1],h.sp,h.x[19],h.x[20]);finish(&h,h.x[0],h.x[30]);}else halt(&h,4,entry,entry,0);}return(int)r->status;
}


