/* Real 21G93 pmap_bootstrap prefix, static lock-group and compact-ID
 * allocation. Raw pointers are consumed exactly as supplied by this Bus;
 * the caller runs the actual page-chain producer before using static IDs. */
#include "pmap_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define GROUP K(ab81948)
#define TABLE K(ab2c338)
#define PMAP K(ab81820)
typedef struct {const mapper_bus*b;pmap_initialize_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void load_pair(H*h,U pc,U a){(void)rd(h,pc,a,8);(void)rd(h,pc,a+8,8);}
static void pac(H*h,U pc){if(!(h->profile&4))stop(h,3,pc,UINT64_C(0xd503237f),8);}
static U action(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))stop(h,3,pc,word,0);h->r->actions++;return v;}
static U call(H*h,U pc,U target,U a0,U a1,U a2,unsigned mask){service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.arguments={a0,a1,a2},.defined_argument_mask=mask};service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&r):0;if(!ok||r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);memset(c,0,sizeof(*c));return r.value;}
static U cas(H*h,U pc,U a,U expect,U desired,unsigned n){U old=rd(h,pc,a,n);wr(h,pc,a,n,old==expect?desired:old);return old;}
static void vector(H*h,U pc,U a,unsigned char v[16]){for(unsigned j=0;j<16;j+=8){U word=rd(h,pc,a+j,8);for(unsigned k=0;k<8;k++)v[j+k]=(unsigned char)(word>>(k*8));}}
static U name_length(H*h,U address,U sp,U fp,U ret){
 pac(h,K(7fc68c0));sp-=16;pair(h,K(7fc68c4),sp,fp,ret);U aligned=address&~UINT64_C(15);unsigned char v[16],lane[16],mask[16];vector(h,K(7fc68d0),aligned,v);vector(h,K(7fc68d8),K(7fc6800),lane);vector(h,K(7fc68e4),K(7fc6810)-(address&15),mask);
 for(unsigned j=0;j<16;j++)v[j]|=mask[j];
 for(;;){unsigned zero=0;for(unsigned j=0;j<16;j++)if(!v[j])zero=1;if(zero)break;aligned+=16;vector(h,K(7fc68f0),aligned,v);}
 unsigned index=255;for(unsigned j=0;j<16;j++){unsigned n=(v[j]?255:0)|lane[j];if(n<index)index=n;}
 load_pair(h,K(7fc691c),sp);return aligned-address+index;
}
static void copy_small(H*h,U to,U from,U n,U sp,U fp,U ret){
 pac(h,K(7fc0a50));sp-=16;pair(h,K(7fc0a54),sp,fp,ret);
 if(to-from<n){stop(h,4,K(7fc0b2c),K(7fc0b2c),0);}
 if(n>=64)stop(h,4,K(7fc0a74),K(7fc0a74),0);
 while(n>=8){U v=rd(h,K(7fc0af8),from,8);from+=8;wr(h,K(7fc0afc),to,8,v);to+=8;n-=8;}
 while(n){U v=rd(h,K(7fc0b10),from++,1);wr(h,K(7fc0b14),to++,1,v);n--;}
 load_pair(h,K(7fc0b24),sp);
}
static void group_name(H*h,U destination,U name,U sp,U fp){
 pac(h,K(8125fcc));sp-=0x30;pair(h,K(8125fd0),sp,0,0);pair(h,K(8125fd4),sp+0x10,0,0);pair(h,K(8125fd8),sp+0x20,fp,K(802b61c));
 U n=name_length(h,name,sp,sp+0x20,K(8125ff4));
 if(n+1<64)copy_small(h,destination,name,n+1,sp,sp+0x20,K(8126010));
 else{copy_small(h,destination,name,63,sp,sp+0x20,K(812602c));wr(h,K(812602c),destination+63,1,0);}
 load_pair(h,K(8126034),sp+0x20);load_pair(h,K(8126038),sp+0x10);load_pair(h,K(812603c),sp);
}
static void compact_panic(H*h,U sp){wr(h,K(7ffdb4c),sp+8,8,K(70471e1));wr(h,K(7ffdb4c),sp+16,8,0xb2);wr(h,K(7ffdb50),sp,8,TABLE);(void)call(h,K(7ffdb5c),K(872d078),K(70471ba),0,0,1);stop(h,4,K(7ffdb60),K(7ffdb60),0);}
static U compact_id(H*h,U caller_sp,U fp){
 pac(h,K(7ffd9f0));U sp=caller_sp-0x70;
 pair(h,K(7ffd9f8),sp+0x20,0,0);pair(h,K(7ffd9fc),sp+0x30,0,0);pair(h,K(7ffda00),sp+0x40,0,0);pair(h,K(7ffda04),sp+0x50,0,0);pair(h,K(7ffda08),sp+0x60,fp,K(802b660));
 U first=rd(h,K(7ffda14),TABLE+0xe0,4);if(first>>21)compact_panic(h,sp);
 restart:;
 unsigned idx=22-(unsigned)__builtin_clz((unsigned)first|0x3ffu),end=(idx>11?idx:11)+1;
 for(;idx<end;idx++){
  U array=rd(h,K(7ffda94),TABLE+idx*8,8);
  if(!array){(void)call(h,K(7ffda48),K(7ffdb60),TABLE,idx,0,3);first=rd(h,K(7ffda4c),TABLE+0xe0,4);if(((unsigned)first|0x3ffu)>=0x200000)compact_panic(h,sp);goto restart;}
  U bitmap=rd(h,K(7ffdaa0),TABLE+0x60+idx*8,8),bits=idx?(U)(uint32_t)(512u<<(idx&31)):1024,bit=0,word=0;
  for(;bit<bits;bit+=64){word=rd(h,K(7ffdac4),bitmap+bit/8,8);if(word)break;}
  if(!word)continue;
  bit|=(unsigned)__builtin_ctzll(word);U id=(uint32_t)((idx?(uint32_t)(512u<<(idx&31)):0)+(uint32_t)bit);if(id>0xffff)compact_panic(h,sp);
  U count=rd(h,K(7ffdaf4),TABLE+0xdc,4);wr(h,K(7ffdb00),TABLE+0xdc,4,(uint32_t)(count+1));wr(h,K(7ffdb00),TABLE+0xe0,4,(uint32_t)(id+1));
  U at=bitmap+((bit>>3)&0x1ffffff8);word=rd(h,K(7ffdb14),at,8);wr(h,K(7ffdb1c),at,8,word&~(UINT64_C(1)<<(bit&63)));wr(h,K(7ffdb20),array+id*8,8,GROUP);
  for(unsigned j=0;j<5;j++){load_pair(h,K(7ffdb24)+j*4,sp+0x60-j*16);}
  return id;
 }
 compact_panic(h,sp);return 0;
}
static U group(H*h,U flags,U caller_sp,U fp){
 pac(h,K(802b5d0));U sp=caller_sp-0x30;pair(h,K(802b5d4),sp,0,0);pair(h,K(802b5d8),sp+0x10,0,0);pair(h,K(802b5dc),sp+0x20,fp,K(8141b10));
 wr(h,K(802b5ec),GROUP+0x54,4,0);for(unsigned j=0;j<5;j++)pair(h,K(802b5f4)+j*4,GROUP+0x44-j*16,0,0);wr(h,K(802b610),GROUP,4,1);group_name(h,GROUP+0x18,K(7059033),sp,sp+0x20);
 U phase=rd(h,K(802b620),K(7a92e04),4);
 if(phase>=4){U thread=action(h,K(802b638),UINT64_C(0xd538d081)),token=rd(h,K(802b63c),thread+0x4a0,4),old=cas(h,K(802b640),K(ab2c400),0,token,8);if(old)(void)call(h,K(802b6ac),K(802bd98),K(ab2c3f8),thread,0,7);}
 U id=compact_id(h,sp,sp+0x20);wr(h,K(802b664),GROUP+4,4,(uint32_t)(id|flags));phase=rd(h,K(802b668),K(7a92e04),4);
 if(phase>=4){U thread=action(h,K(802b674),UINT64_C(0xd538d081)),token=rd(h,K(802b678),thread+0x4a0,4),old=cas(h,K(802b680),K(ab2c400),token,0,4);if(old!=token)(void)call(h,K(802b6bc),K(802ca00),K(ab2c3f8),thread,old,7);}
 load_pair(h,K(802b690),sp+0x20);load_pair(h,K(802b694),sp+0x10);load_pair(h,K(802b698),sp);return GROUP;
}
static void run(H*h,const U x[31],U caller_sp){
 pac(h,K(8141acc));U sp=caller_sp-0x70;pair(h,K(8141ad4),sp+0x20,x[26],x[25]);pair(h,K(8141ad8),sp+0x30,x[24],x[23]);pair(h,K(8141adc),sp+0x40,x[22],x[21]);pair(h,K(8141ae0),sp+0x50,x[20],x[19]);pair(h,K(8141ae4),sp+0x60,x[29],x[30]);wr(h,K(8141af0),sp+0x10,8,0);
 U flags=rd(h,K(8141af8),K(79d1c48),4),g=group(h,flags,sp,sp+0x60);wr(h,K(8141b18),PMAP+0x98,2,0);
 U va=rd(h,K(8141b20),K(79d9100),8),pa=rd(h,K(8141b28),K(79d90f8),8);pair(h,K(8141b2c),PMAP,va,pa);h->r->root_pa=pa;h->r->root_va=va;
 U lower=rd(h,K(8141b34),K(700ec50),8),upper=rd(h,K(8141b34),K(700ec58),8);pair(h,K(8141b38),PMAP+0x10,lower,upper);
 wr(h,K(8141b40),PMAP+0x88,4,1);wr(h,K(8141b48),PMAP+0x94,2,0x101);wr(h,K(8141b4c),PMAP+0x92,1,0);h->r->attribute=K(79d85b0);wr(h,K(8141b58),PMAP+0x20,8,h->r->attribute);pair(h,K(8141b5c),PMAP+0x60,0,0);wr(h,K(8141b60),PMAP+0x80,8,0);wr(h,K(8141b64),PMAP+0x9a,1,1);wr(h,K(8141b68),PMAP+0x90,2,0);
 U policy=rd(h,K(8141b70),K(79d1cc0),4),lock=rd(h,K(8141b88),K(700da10),8);wr(h,K(8141b8c),PMAP+0x30,8,lock);wr(h,K(8141b90),PMAP+0x38,2,0);wr(h,K(8141b94),PMAP+0x3a,2,0x42^((policy>>15)&2));wr(h,K(8141b98),PMAP+0x3c,4,0);
 U count=rd(h,K(8141ba0),g+0x14,4);wr(h,K(8141ba0),g+0x14,4,(uint32_t)(count+1));flags=rd(h,K(8141ba4),g+4,4);
 if(flags&0x80000000){count=rd(h,K(8141bac),g,4);wr(h,K(8141bac),g,4,(uint32_t)(count+1));if((uint32_t)(count+0xf0000001u)<=0xf0000001u)(void)call(h,K(8141e7c),K(8738138),GROUP,0,0,1);}
 U args=rd(h,K(8141bc4),K(7ad54b0),8),asids=rd(h,K(8141bc8),args+0x68,4);wr(h,K(8141bd0),K(79d87b4),4,asids);
 U child[31];memcpy(child,x,sizeof(child));child[0]=g;child[19]=x[0];child[23]=PMAP;child[24]=K(79d8000);child[25]=((uint32_t)(asids+63)>>3)&0x1ffffff8;child[29]=sp+0x60;child[30]=K(8141be4);pmap_boot_data_result r;
 vm_pmap_boot_data_reference(h->b,K(814ca24),child,sp,K(8141be4),h->profile,h->invoke,h->opaque,&r);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;stop(h,r.status?r.status:4,r.stop,r.missing,r.width);}stop(h,4,K(8141be4),K(8141be4),0);
}
int vm_pmap_initialize_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,pmap_initialize_result*r){
 (void)ret;memset(r,0,sizeof(*r));H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};if(setjmp(h.fault))return (int)r->status;
 if(entry!=K(8141acc))stop(&h,4,entry,entry,0);
 run(&h,x,sp);return (int)r->status;
}
