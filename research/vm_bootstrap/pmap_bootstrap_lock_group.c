/* 21G93 structured lck_grp_init -> strlcpy/strlen/memcpy/compact ID -> RETAB. */
#include "pmap_bootstrap_lock_group.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;pmap_bootstrap_lock_group_result*r;pmap_steal_mapping_state f;U qm;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U reg(H*h,unsigned j,U pc){if(!(h->f.known_mask>>j&1))stop(h,5,pc,j,8);return h->f.x[j];}
static void set(H*h,unsigned j,U v){h->f.x[j]=v;h->f.known_mask|=UINT64_C(1)<<j;}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void save(H*h,U pc,U a,unsigned i,unsigned j){U v=reg(h,i,pc),w=reg(h,j,pc);wr(h,pc,a,8,v);wr(h,pc,a+8,8,w);}
static void restore(H*h,U pc,U a,unsigned i,unsigned j){set(h,i,rd(h,pc,a,8));set(h,j,rd(h,pc,a+8,8));}
static void cmp(H*h,U a,U b,unsigned n){U m=n==32?UINT32_MAX:UINT64_MAX,s=UINT64_C(1)<<(n-1);a&=m;b&=m;U v=(a-b)&m;h->f.nzcv=(v&s?8:0)|(!v?4:0)|(a>=b?2:0)|(((a^b)&(a^v)&s)?1:0);h->f.nzcv_known=1;}
static U act(H*h,unsigned kind,U pc,U word){U v=h->f.sp,op=reg(h,30,pc);if(!h->b||!h->b->action||!h->b->action(h->b->opaque,kind,pc,op,&v))stop(h,3,pc,word,0);h->r->actions++;return v;}
static void pac(H*h,U pc){set(h,30,act(h,17,pc,UINT64_C(0xd503237f)));}
static void ret(H*h,U pc,U expected){U to=act(h,18,pc,UINT64_C(0xd65f0fff));if(to!=expected)stop(h,4,to,to,0);h->r->helper_returns++;}
static void qset(H*h,unsigned q,const unsigned char a[16]){for(unsigned w=0;w<2;w++){U v=0;for(unsigned j=0;j<8;j++)v|=(U)a[w*8+j]<<(j*8);h->f.q[q*2+w]=v;}h->qm|=UINT64_C(1)<<q;}
static void qread(H*h,U pc,U a,unsigned q,unsigned char v[16]){for(unsigned w=0;w<2;w++){U x=rd(h,pc,a+w*8,8);for(unsigned j=0;j<8;j++)v[w*8+j]=(unsigned char)(x>>(j*8));}qset(h,q,v);}
static void length(H*h){
 pac(h,K(7fc68c0));h->f.sp-=16;U sp=h->f.sp;save(h,K(7fc68c4),sp,29,30);set(h,29,sp);set(h,1,reg(h,0,K(7fc68cc))&~UINT64_C(15));unsigned char v[16],lane[16],mask[16],reduced[16]={0};qread(h,K(7fc68d0),h->f.x[1],0,v);set(h,3,K(7fc6800));qread(h,K(7fc68d8),h->f.x[3],2,lane);set(h,3,h->f.x[3]+16);set(h,2,h->f.x[0]&15);set(h,3,h->f.x[3]-h->f.x[2]);qread(h,K(7fc68e4),h->f.x[3],1,mask);unsigned min=255;for(unsigned j=0;j<16;j++){v[j]|=mask[j];if(v[j]<min)min=v[j];}qset(h,0,v);reduced[0]=(unsigned char)min;qset(h,1,reduced);set(h,2,min);if(min)stop(h,3,K(7fc68f0),UINT64_C(0x3cc10c20),0);
 min=255;for(unsigned j=0;j<16;j++){v[j]=(v[j]?255:0)|lane[j];if(v[j]<min)min=v[j];}qset(h,0,v);memset(reduced,0,16);reduced[0]=(unsigned char)min;qset(h,1,reduced);set(h,2,min);set(h,0,h->f.x[1]-h->f.x[0]+h->f.x[2]);restore(h,K(7fc691c),sp,29,30);h->f.sp+=16;ret(h,K(7fc6920),K(8125ff4));
}
static void copy(H*h){
 pac(h,K(7fc0a50));h->f.sp-=16;U sp=h->f.sp;save(h,K(7fc0a54),sp,29,30);set(h,29,sp);set(h,3,reg(h,0,K(7fc0a5c))-reg(h,1,K(7fc0a5c)));cmp(h,h->f.x[3],reg(h,2,K(7fc0a60)),64);if(h->f.x[3]<h->f.x[2])stop(h,3,K(7fc0b2c),UINT64_C(0xb4000643),0);set(h,3,h->f.x[0]);cmp(h,h->f.x[2],64,64);if(h->f.x[2]>=64)stop(h,3,K(7fc0a74),UINT64_C(0x91008063),0);
 for(;;){U old=h->f.x[2];cmp(h,old,8,64);set(h,2,old-8);if(old<8)break;set(h,6,rd(h,K(7fc0af8),h->f.x[1],8));set(h,1,h->f.x[1]+8);wr(h,K(7fc0afc),h->f.x[3],8,h->f.x[6]);set(h,3,h->f.x[3]+8);}
 U old=h->f.x[2],v=old+8;h->f.nzcv=(v>>63?8:0)|(!v?4:0)|(v<old?2:0)|((~(old^8)&(old^v))>>63);h->f.nzcv_known=1;set(h,2,v);
 while(h->f.x[2]){set(h,6,rd(h,K(7fc0b10),h->f.x[1],1));set(h,1,h->f.x[1]+1);wr(h,K(7fc0b14),h->f.x[3],1,h->f.x[6]);set(h,3,h->f.x[3]+1);cmp(h,h->f.x[2],1,64);set(h,2,h->f.x[2]-1);}
 h->f.sp=reg(h,29,K(7fc0b20));restore(h,K(7fc0b24),h->f.sp,29,30);h->f.sp+=16;ret(h,K(7fc0b28),K(8126010));
}
static void name(H*h){
 pac(h,K(8125fcc));h->f.sp-=0x30;U sp=h->f.sp;save(h,K(8125fd0),sp,22,21);save(h,K(8125fd4),sp+0x10,20,19);save(h,K(8125fd8),sp+0x20,29,30);set(h,29,sp+0x20);set(h,22,reg(h,2,K(8125fe0)));set(h,21,reg(h,1,K(8125fe4)));set(h,20,reg(h,0,K(8125fe8)));set(h,0,h->f.x[1]);set(h,30,K(8125ff4));length(h);set(h,19,h->f.x[0]);set(h,2,h->f.x[0]+1);cmp(h,h->f.x[2],h->f.x[22],64);if(h->f.x[2]>=h->f.x[22])stop(h,3,K(8126014),UINT64_C(0xb40000f6),0);set(h,0,h->f.x[20]);set(h,1,h->f.x[21]);set(h,30,K(8126010));copy(h);set(h,0,h->f.x[19]);restore(h,K(8126034),sp+0x20,29,30);restore(h,K(8126038),sp+0x10,20,19);restore(h,K(812603c),sp,22,21);h->f.sp+=0x30;ret(h,K(8126040),K(802b61c));
}
static void compact(H*h){
 pac(h,K(7ffd9f0));h->f.sp-=0x70;U sp=h->f.sp;for(unsigned i=0;i<4;i++)save(h,K(7ffd9f8)+4*i,sp+0x20+16*i,26-2*i,25-2*i);save(h,K(7ffda08),sp+0x60,29,30);set(h,29,sp+0x60);set(h,20,reg(h,0,K(7ffda10)));set(h,8,rd(h,K(7ffda14),h->f.x[0]+0xe0,4));set(h,9,(uint32_t)h->f.x[8]>>21);if(h->f.x[9])stop(h,3,K(7ffdb40),UINT64_C(0x52801648),0);set(h,19,reg(h,2,K(7ffda20)));set(h,21,reg(h,1,K(7ffda24)));set(h,8,(uint32_t)h->f.x[8]|0x3ff);set(h,8,(unsigned)__builtin_clz((unsigned)h->f.x[8]));set(h,22,22);set(h,23,11);set(h,24,512);set(h,25,15);set(h,1,(uint32_t)(h->f.x[22]-h->f.x[8]));cmp(h,h->f.x[1],11,32);set(h,8,h->f.x[1]>11?h->f.x[1]:h->f.x[23]);set(h,10,(uint32_t)(h->f.x[8]+1));set(h,9,h->f.x[20]+(h->f.x[1]<<3));set(h,8,rd(h,K(7ffda94),h->f.x[9],8));if(!h->f.x[8])stop(h,4,K(7ffdb60),K(7ffdb60),0);set(h,12,0);set(h,9,rd(h,K(7ffdaa0),h->f.x[9]+0x60,8));set(h,11,(uint32_t)((uint32_t)h->f.x[24]<<(h->f.x[1]&31)));set(h,13,(uint32_t)(h->f.x[11]-1));set(h,13,(uint32_t)h->f.x[13]>>6);cmp(h,h->f.x[1],0,64);if(!h->f.x[1])set(h,13,h->f.x[25]);set(h,13,(h->f.x[13]<<6)+64);set(h,14,h->f.x[9]);set(h,15,rd(h,K(7ffdac4),h->f.x[14],8));if(!h->f.x[15])stop(h,3,K(7ffdacc),UINT64_C(0x9101018c),0);set(h,13,(unsigned)__builtin_ctzll(h->f.x[15]));set(h,12,(uint32_t)(h->f.x[12]|h->f.x[13]));if(h->f.x[12]>>31)stop(h,3,K(7ffda84),UINT64_C(0x91000421),0);cmp(h,h->f.x[1],0,64);set(h,10,h->f.x[1]?(uint32_t)h->f.x[11]:0);set(h,0,(uint32_t)(h->f.x[12]+h->f.x[10]));cmp(h,h->f.x[0],h->f.x[21],32);if(h->f.x[0]>h->f.x[21])stop(h,3,K(7ffdb40),UINT64_C(0x52801648),0);
 h->r->compact_id=h->f.x[0];set(h,10,rd(h,K(7ffdaf4),h->f.x[20]+0xdc,4));set(h,10,(uint32_t)(h->f.x[10]+1));set(h,11,(uint32_t)(h->f.x[0]+1));wr(h,K(7ffdb00),h->f.x[20]+0xdc,4,h->f.x[10]);wr(h,K(7ffdb00),h->f.x[20]+0xe0,4,h->f.x[11]);set(h,10,UINT64_C(1)<<(h->f.x[12]&63));set(h,11,(h->f.x[12]>>3)&0x1ffffff8);set(h,12,rd(h,K(7ffdb14),h->f.x[9]+h->f.x[11],8));set(h,10,h->f.x[12]&~h->f.x[10]);wr(h,K(7ffdb1c),h->f.x[9]+h->f.x[11],8,h->f.x[10]);wr(h,K(7ffdb20),h->f.x[8]+(uint32_t)h->f.x[0]*8,8,h->f.x[19]);restore(h,K(7ffdb24),sp+0x60,29,30);for(unsigned i=0;i<4;i++)restore(h,K(7ffdb28)+4*i,sp+0x50-16*i,20+2*i,19+2*i);h->f.sp+=0x70;ret(h,K(7ffdb3c),K(802b660));
}
static void run(H*h){
 if(!h->f.sp_known){stop(h,5,K(802b5d0),31,8);}pac(h,K(802b5d0));h->f.sp-=0x30;U sp=h->f.sp;save(h,K(802b5d4),sp,22,21);save(h,K(802b5d8),sp+0x10,20,19);save(h,K(802b5dc),sp+0x20,29,30);set(h,29,sp+0x20);set(h,20,reg(h,2,K(802b5e4)));set(h,19,reg(h,0,K(802b5e8)));h->r->group=h->f.x[19];wr(h,K(802b5ec),h->f.x[0]+0x54,4,0);unsigned char zero[16]={0};qset(h,0,zero);for(unsigned j=0;j<5;j++){wr(h,K(802b5f4)+4*j,h->f.x[0]+0x44-16*j,8,0);wr(h,K(802b5f4)+4*j,h->f.x[0]+0x4c-16*j,8,0);}set(h,8,1);set(h,0,h->f.x[0]+0x18);wr(h,K(802b610),h->f.x[19],4,h->f.x[8]);set(h,2,64);set(h,30,K(802b61c));name(h);set(h,22,K(7a92000));set(h,8,rd(h,K(802b620),h->f.x[22]+0xe04,4));set(h,21,K(ab2c400));cmp(h,h->f.x[8],4,32);if(h->f.x[8]>=4){set(h,8,0);stop(h,3,K(802b638),UINT64_C(0xd538d081),0);}set(h,0,K(ab2c338));set(h,1,65535);set(h,2,h->f.x[19]);set(h,30,K(802b660));compact(h);set(h,8,(uint32_t)(h->f.x[0]|h->f.x[20]));wr(h,K(802b664),h->f.x[19]+4,4,h->f.x[8]);set(h,8,rd(h,K(802b668),h->f.x[22]+0xe04,4));cmp(h,h->f.x[8],4,32);if(h->f.x[8]>=4)stop(h,3,K(802b674),UINT64_C(0xd538d081),0);set(h,0,h->f.x[19]);restore(h,K(802b690),sp+0x20,29,30);restore(h,K(802b694),sp+0x10,20,19);restore(h,K(802b698),sp,22,21);h->f.sp+=0x30;ret(h,K(802b69c),K(8141b10));h->r->value=h->f.x[0];h->r->stop=K(8141b10);h->r->returned=1;
}
int vm_pmap_bootstrap_lock_group_reference(const mapper_bus*b,U entry,const pmap_steal_mapping_state*input,U qm,pmap_bootstrap_lock_group_result*r,pmap_steal_mapping_state*out){
 if(!r){return 4;}memset(r,0,sizeof(*r));H h={.b=b,.r=r,.qm=qm};if(input)h.f=*input;if(!setjmp(h.fault)){if(!input||entry!=K(802b5d0))stop(&h,4,entry,entry,0);run(&h);}r->q_known_mask=h.qm;h.f.q_known=(h.qm==UINT64_C(0xffffffff));if(out)*out=h.f;return(int)r->status;
}
