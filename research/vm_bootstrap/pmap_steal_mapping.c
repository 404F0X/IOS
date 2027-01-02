/* Exact finite 21G93 pmap_steal_memory -> pmap_enter_options_internal ->
 * pmap_expand prefix. Public algorithm: vm_resident.c1232 and SPTM pmap.c5534,
 * 6272; actual raw PA ABI, frames and byte widths come from the KC words. */
#include "pmap_steal_mapping.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_steal_mapping_result*r;U x[31],sp,nzcv,q[64],known;unsigned flags_known;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U v,U w){wr(h,pc,a,8,v);wr(h,pc,a+8,8,w);}
static void save(H*h,U pc,U a,unsigned i,unsigned j){pair(h,pc,a,h->x[i],h->x[j]);}
static U act(H*h,unsigned kind,U pc,U word,U value,U modifier){U out=modifier;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,value,&out))stop(h,3,pc,word,0);h->r->actions++;return out;}
static void sign(H*h,U pc){h->x[30]=act(h,17,pc,UINT64_C(0xd503237f),h->x[30],h->sp);}
static void cmp(H*h,U a,U b,unsigned bits){U mask=bits==32?UINT32_MAX:UINT64_MAX,signbit=UINT64_C(1)<<(bits-1),r=(a-b)&mask;a&=mask;b&=mask;h->nzcv=((r&signbit)?8:0)|(!r?4:0)|(a>=b?2:0)|(((a^b)&(a^r)&signbit)?1:0);}
static void tst(H*h,U a){h->nzcv=(a>>63?8:0)|(!a?4:0);}
static void pending(H*h,U pc,U target,U mask){service_table_call*q=&h->r->pending;*q=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(q->arguments,h->x,sizeof(q->arguments));h->x[30]=pc+4;stop(h,4,target,target,0);}
static void prefetch(H*h){
 U*x=h->x;x[8]=K(7ad6000);x[8]=rd(h,K(8727244),x[8]+0x480,8);x[9]=K(7ad6000);x[9]=rd(h,K(872724c),x[9]+0x488,8);cmp(h,x[8],x[0],64);
 if(!(h->nzcv&2)||(h->nzcv&4))cmp(h,x[9],x[0],64);else h->nzcv=0;
 if((h->nzcv&2)&&!(h->nzcv&4))stop(h,3,K(87272e4),UINT64_C(0xf0ff9d69),0);
 x[8]=K(7ad6000);x[8]=rd(h,K(8727260),x[8]+0x4c0,4);
 if(x[8])stop(h,3,K(8727268),UINT64_C(0x5100050a),0);
 x[0]=4;
}
static void allocate(H*h){
 pmap_alloc_page_result r;pmap_pte_page_state f;
 vm_pmap_alloc_page_reference(h->b,K(814cde8),h->x,h->sp,K(813ddd8),8,h->invoke,h->opaque,&r,&f);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 memcpy(h->x,f.x,sizeof(h->x));h->sp=f.sp;h->known=f.known_mask;h->flags_known=0;
 if(r.status){h->r->pending=r.pending;stop(h,r.status,r.stop,r.missing,r.width);}
 stop(h,4,K(813ddd8),K(813ddd8),0);
}
static void expand(H*h){
 U*x=h->x;sign(h,K(813dc60));h->sp-=0x110;U sp=h->sp;
 for(unsigned i=0;i<5;i++){unsigned a=28-i*2;save(h,K(813dc68)+i*4,sp+0xb0+i*16,a,a-1);}save(h,K(813dc7c),sp+0x100,29,30);x[29]=sp+0x100;
 x[8]=rd(h,K(813dc84),x[0]+0x10,8);cmp(h,x[8],x[1],64);if(x[8]>x[1])stop(h,4,K(813e208),K(813e208),0);
 x[19]=x[1];x[20]=x[0];x[8]=rd(h,K(813dc98),x[0]+0x18,8);cmp(h,x[8],x[1],64);if(x[8]<=x[1])stop(h,4,K(813e208),K(813e208),0);
 x[24]=rd(h,K(813dca4),x[20]+0x20,8);x[25]=rd(h,K(813dca8),x[24]+0x40,4);cmp(h,x[25],x[3],32);if(x[25]>=x[3])stop(h,4,K(813e1dc),K(813e1dc),0);
 x[26]=0;x[9]=rd(h,K(813dcb8),x[24]+0x58,8);x[8]=0x4000;x[16]=K(ab81820);x[10]=K(ab818f4);x[11]=K(ab81900);x[12]=K(ab818f0);x[13]=K(ab818fc);x[8]=x[9]?x[8]/x[9]:0;
 x[14]=(uint32_t)x[3];wr(h,K(813dcf0),x[29]-0x78,8,x[14]);x[28]=K(ab4b000);x[14]=K(ab48000);x[15]=K(ab4ce30);x[8]--;wr(h,K(813dd10),sp+0x60,8,x[8]);
 x[17]=x[20];x[8]=rd(h,K(813dd18),x[17],8);x[17]+=0x30;x[23]=(uint32_t)x[2]&1;cmp(h,x[20],x[16],64);
 x[10]=x[20]==x[16]?x[11]:x[10];pair(h,K(813dd28),sp+0x70,x[10],x[17]);x[10]=x[20]==x[16]?x[13]:x[12];wr(h,K(813dd30),sp+0x68,8,x[10]);x[10]=x[19]+0x4000;x[9]>>=3;pair(h,K(813dd3c),sp+0x50,x[10],x[9]);
 x[9]=0x3fff;x[21]=x[15]-x[14];x[9]+=x[21];x[22]=x[9]&~UINT64_C(0x3fff);x[9]=act(h,8,K(813dd50),UINT64_C(0xd538d089),UINT64_C(0xd538d089),0);wr(h,K(813dd54),sp+0x80,8,x[9]);wr(h,K(813dd58),x[29]-0x70,8,x[24]);
 if(!x[8])stop(h,3,K(813dd60),UINT64_C(0x92748f40),0);
 x[9]=rd(h,K(813dd7c),x[24],8);x[10]=0x38;x[9]=x[25]*x[10]+x[9];{U a=x[9];x[9]=rd(h,K(813dd88),a+0x10,8);x[10]=rd(h,K(813dd88),a+0x18,8);}
 x[10]&=x[19];x[9]=x[10]>>(x[9]&63);x[27]=x[8]+(U)(uint32_t)x[9]*8;x[26]=rd(h,K(813dd98),x[27],8);x[8]=(uint32_t)~x[26];tst(h,x[8]&3);
 if(!(x[8]&3))stop(h,4,K(813dda8),K(813dda8),0);
 x[1]=x[23];wr(h,K(813ddcc),x[29]-0x68,8,0);x[0]=x[29]-0x68;x[30]=K(813ddd8);allocate(h);
}
static void mapping(H*h){
 U*x=h->x;sign(h,K(813cc90));h->sp-=0x1b0;U sp=h->sp;pair(h,K(813cc98),sp+0x140,h->q[18],h->q[16]);
 for(unsigned i=0;i<5;i++){unsigned a=28-i*2;save(h,K(813cc9c)+4*i,sp+0x150+i*16,a,a-1);}save(h,K(813ccb0),sp+0x1a0,29,30);x[29]=sp+0x1a0;
 wr(h,K(813ccb8),x[29]-0xc8,4,x[7]);x[24]=x[6];x[23]=x[5];wr(h,K(813ccc4),sp+0x90,4,x[4]);wr(h,K(813ccc8),sp+0xbc,4,x[3]);x[22]=x[2];x[20]=x[1];x[19]=x[0];
 x[8]=K(ab4d000);x[8]=rd(h,K(813cce0),x[8],8);wr(h,K(813cce4),x[29]-0x70,8,x[8]);x[0]=rd(h,K(813cce8),x[0]+8,8);x[30]=K(813ccf0);prefetch(h);x[0]=x[22];x[30]=K(813ccf8);prefetch(h);
 x[26]=rd(h,K(813ccf8),x[19]+0x20,8);x[8]=rd(h,K(813ccfc),x[26],8);x[9]=rd(h,K(813cd00),x[26]+0x48,4);x[10]=0x38;x[8]+=x[9]*x[10];x[8]=rd(h,K(813cd0c),x[8]+8,8);tst(h,x[8]&x[20]);if(x[8]&x[20])stop(h,4,K(813db74),K(813db74),0);
 x[21]=K(ab81820);cmp(h,x[19],x[21],64);if(x[19]==x[21]){x[9]=UINT64_C(0x17000200000);x[9]+=x[20];x[9]>>=17;cmp(h,x[9],4,64);if(x[9]<=4)stop(h,4,K(813da58),K(813da58),0);}
 tst(h,x[8]&x[22]);if(x[8]&x[22])stop(h,4,K(813db94),K(813db94),0);cmp(h,x[19],x[21],64);
 if(x[19]==x[21]){x[8]=rd(h,K(813cd50),sp+0xbc,4);if(x[8]&4)stop(h,4,K(813dbb4),K(813dbb4),0);}
 x[8]=rd(h,K(813cd58),x[29]+0x10,1);wr(h,K(813cd5c),sp+0xcc,4,x[8]);wr(h,K(813cd60),sp+0xc0,8,x[22]);x[22]&=UINT64_C(0xfffffffff000);x[8]=K(79d8000);x[8]=rd(h,K(813cd6c),x[8]+0x959,1);wr(h,K(813cd70),sp+0xb4,4,x[24]);wr(h,K(813cd70),sp+0xb8,4,x[23]);
 if(x[8]){stop(h,4,K(813da8c),K(813da8c),0);}cmp(h,x[19],x[21],64);if(x[19]!=x[21]){x[0]=x[19]+0x30;pending(h,K(813cd84),K(802dcbc),1);}
 wr(h,K(813cd88),sp+0xd0,8,x[22]);x[22]=x[19]+0x30;x[23]=0x38;x[8]=rd(h,K(813cd94),x[19]+0x10,8);cmp(h,x[8],x[20],64);if(x[8]>x[20])goto miss;
 x[8]=rd(h,K(813cda0),x[19]+0x18,8);cmp(h,x[8],x[20],64);if(x[8]<=x[20])goto miss;
 x[28]=rd(h,K(813cdac),x[19]+0x20,8);x[8]=rd(h,K(813cdb0),x[28]+0x40,4);cmp(h,x[8],3,32);if(x[8]>=3)goto miss;
 x[9]=rd(h,K(813cdbc),x[19],8);x[10]=rd(h,K(813cdc0),x[28],8);x[10]+=x[8]*x[23];{U a=x[10];x[10]=rd(h,K(813cdc8),a+0x10,8);x[11]=rd(h,K(813cdc8),a+0x18,8);}x[11]&=x[20];x[10]=x[11]>>(x[10]&63);x[27]=x[9]+(U)(uint32_t)x[10]*8;cmp(h,x[8],3,32);
 x[25]=x[8]-3;x[9]=x[8]<<6;x[24]=x[9]-(x[8]<<3);x[8]=rd(h,K(813cdec),x[27],8);x[9]=(uint32_t)~x[8];tst(h,x[9]&3);if(!(x[9]&3))stop(h,3,K(813cdfc),UINT64_C(0x92748d00),0);
 miss:x[8]=K(79d8000);x[8]=rd(h,K(813ce44),x[8]+0x959,1);if(x[8])stop(h,4,K(813cea0),K(813cea0),0);x[24]=x[21];cmp(h,x[19],x[21],64);if(x[19]!=x[21]){x[0]=x[22];pending(h,K(813ce5c),K(802e72c),1);}
 x[3]=rd(h,K(813ce68),x[26]+0x48,4);x[0]=x[19];x[1]=x[20];x[2]=rd(h,K(813ce74),x[29]-0xc8,4);x[30]=K(813ce7c);expand(h);
}
static void steal(H*h){
 U*x=h->x;sign(h,K(8106340));h->sp-=0x90;U sp=h->sp;for(unsigned i=0;i<5;i++){unsigned a=28-i*2;save(h,K(8106348)+4*i,sp+0x30+i*16,a,a-1);}save(h,K(810635c),sp+0x80,29,30);x[29]=sp+0x80;
 x[8]=K(ab81000);x[9]=rd(h,K(8106368),x[8]+0xb48,8);x[10]=K(ab81000);x[11]=rd(h,K(8106370),x[10]+0x9b0,8);cmp(h,x[9],x[11],64);if(x[9]==x[11])stop(h,4,K(810637c),K(810637c),0);
 x[10]=x[0]+7;x[12]=x[10]&~UINT64_C(7);x[10]=x[1]-1;x[11]=7;cmp(h,x[1],0,64);if(!x[1])x[10]=x[11];x[9]+=x[10];x[9]&=~x[10];pair(h,K(81063b8),sp+0x20,x[12],x[9]);x[23]=x[9]+x[12];wr(h,K(81063c0),x[8]+0xb48,8,x[23]);
 x[8]=0x3fff;{U a=x[9];x[8]+=a;cmp(h,x[8],0,64);h->nzcv=(x[8]>>63?8:0)|(!x[8]?4:0)|(x[8]<a?2:0)|((~(a^UINT64_C(0x3fff))&(a^x[8]))>>63);if(x[8]<a)stop(h,4,K(81064fc),K(81064fc),0);}x[19]=x[8]&~UINT64_C(0x3fff);cmp(h,x[19],x[23],64);if(x[19]>=x[23])stop(h,4,K(8106490),K(8106490),0);
 x[24]=K(abea000);x[25]=K(79d9000);x[27]=K(abea000);x[28]=0x1e;x[22]=K(aba0000);x[20]=K(ab5d000);x[21]=K(ab81820);x[9]=rd(h,K(81063fc),x[24]+0x830,1);x[26]=rd(h,K(8106400),x[25]+0x270,8);x[8]=K(79d9000);x[8]=rd(h,K(8106408),x[8]+0x108,8);
 if(!(x[9]&1)){x[9]=x[8]-x[26];x[9]>>=14;wr(h,K(8106418),x[27]+0x834,4,x[9]);x[9]=1;wr(h,K(8106420),x[24]+0x830,1,x[9]);}cmp(h,x[8],x[26],64);if(x[8]==x[26])stop(h,4,K(81064b4),K(81064b4),0);
 x[8]=x[26]+0x4000;wr(h,K(8106430),x[25]+0x270,8,x[8]);x[8]=rd(h,K(8106434),x[27]+0x834,4);x[8]=(uint32_t)(x[8]-1);wr(h,K(810643c),x[27]+0x834,4,x[8]);x[2]=x[26]&UINT64_C(0x3fffffffc000);wr(h,K(8106444),sp,1,x[28]);x[0]=x[21];x[1]=x[19];x[3]=3;x[4]=0;x[5]=0x80;x[6]=0;x[7]=0;x[30]=K(8106468);mapping(h);
}
int vm_pmap_steal_mapping_reference(const mapper_bus*b,U entry,const U input[31],U sp,U ret,const U q[64],U nzcv,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_steal_mapping_result*r,pmap_steal_mapping_state*f){
 (void)ret;if(!r)return 4;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.nzcv=nzcv,.known=UINT64_C(0x7fffffff),.flags_known=1,.invoke=invoke,.opaque=opaque};if(input)memcpy(h.x,input,sizeof(h.x));if(q)memcpy(h.q,q,sizeof(h.q));
 if(!setjmp(h.fault)){if(!input||!q)stop(&h,4,entry,entry,0);if(profile!=8)stop(&h,3,entry,UINT64_C(0xd503237f),0);if(entry==K(8106340))steal(&h);else if(entry==K(813cc90))mapping(&h);else stop(&h,4,entry,entry,0);}
 if(f){memset(f,0,sizeof(*f));memcpy(f->x,h.x,sizeof(h.x));memcpy(f->q,h.q,sizeof(h.q));f->known_mask=h.known;f->sp=h.sp;f->nzcv=h.nzcv;f->sp_known=1;f->nzcv_known=h.flags_known;f->q_known=1;}return(int)r->status;
}
