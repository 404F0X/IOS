/* Actual 21G93 rootmount postallocator prefix; shared PC-aware software Bus.
 * The boundary is partial initialization. MAC allocation remains a callee. */
#include "mount_initialize.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
typedef struct {const mapper_bus*b;vfs_mount_initialize_result*r;U x[31],sp,boundary;
 unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf escape;} H;
static void halt(H*h,unsigned status,U pc,U a,U n){h->r->status=status;h->r->stop=pc;h->r->missing=a;h->r->width=n;h->r->sp=h->sp;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static U mrs(H*h,U pc,U word){U v=0;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,8,pc,word,&v))halt(h,3,pc,word,0);h->r->actions++;return v;}
static U cas(H*h,U pc,U a,unsigned n,U old,U value){if(!(h->profile&1))halt(h,3,pc,pc,n);U seen=get(h,pc,a,n);put(h,pc,a,n,seen==old?value:seen);return seen;}
static void inc(H*h,U pc,U a){U v=get(h,pc,a,4);put(h,pc,a,4,v+1);}
static U call(H*h,U pc,U target,U mask,const U a[8]){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,a,sizeof(c->arguments));h->r->calls++;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);
 if(r.status||!r.returned)halt(h,r.status?r.status:4,r.stop,r.missing,r.width);
 memset(c,0,sizeof(*c));return r.value;
}
static void boundary(H*h,U pc){if(h->boundary==pc){h->r->reached_boundary=1;halt(h,0,pc,0,0);}}
static void pairput(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static void frame29(H*h,U pc,U n,U ret){h->sp-=n;pairput(h,pc,h->sp,h->x[29],ret);h->x[29]=h->sp;}
static void unframe29(H*h,U pc,U n){h->x[29]=get(h,pc,h->sp,8);(void)get(h,pc,h->sp+8,8);h->sp+=n;}
static void vector_copy(H*h,U rpc,U wpc,U src,U dst,unsigned n){U a=get(h,rpc,src,8),b=n==16?get(h,rpc,src+8,8):0;put(h,wpc,dst,8,a);if(n==16)put(h,wpc,dst+8,8,b);}
/* Shared actual slow unlock; all its effects stay on this Bus. */
static void unlock(H*h,U pc,U lock,U thread,U observed,U ret){
 vm_page_release_result r;vm_page_release_unlock_reference(h->b,lock,thread,observed,ret,h->profile&1,h->invoke,h->opaque,&r);
 h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;
 if(r.status||!r.returned){h->r->pending=r.pending;halt(h,r.status?r.status:4,r.stop,r.missing,r.width);} (void)pc;
}
static void locks(H*h,U mp){
 frame29(h,K(8198a10),0x10,K(81a2274));U attr=get(h,K(8198a20),K(ab41b28),4);
 put(h,K(8198a28),mp+0x18,4,0x22000000);put(h,K(8198a28),mp+0x1c,4,attr);put(h,K(8198a2c),mp+0x20,8,0);inc(h,K(8198a34),K(ab41b34));
 if(attr>>31){U a[8]={K(ab41b24)};U v=get(h,K(8198a78),K(ab41b24),4);put(h,K(8198a78),K(ab41b24),4,v+1);if((uint32_t)(v+0xf0000001)<0xf0000002){(void)call(h,K(8198b54),K(8738138),1,a);halt(h,4,K(8198b58),K(8198b58),0);}
  put(h,K(8198a90),mp+0xa00,4,0x22000000);put(h,K(8198a94),mp+0xa04,4,attr);put(h,K(8198a98),mp+0xa08,8,0);inc(h,K(8198aa4),K(ab41b34));
  v=get(h,K(8198aa8),K(ab41b24),4);put(h,K(8198aa8),K(ab41b24),4,v+1);if((uint32_t)(v+0xf0000001)<0xf0000002){(void)call(h,K(8198b54),K(8738138),1,a);halt(h,4,K(8198b58),K(8198b58),0);}
  put(h,K(8198ab8),mp+0x970,4,0x22000000);put(h,K(8198abc),mp+0x974,4,attr);put(h,K(8198ac0),mp+0x978,8,0);inc(h,K(8198ac4),K(ab41b34));
  v=get(h,K(8198ac8),K(ab41b24),4);put(h,K(8198ac8),K(ab41b24),4,v+1);if((uint32_t)(v+0xf0000001)<0xf0000002){(void)call(h,K(8198b54),K(8738138),1,a);halt(h,4,K(8198b58),K(8198b58),0);}
 }else{
  put(h,K(8198a3c),mp+0xa00,4,0x22000000);put(h,K(8198a40),mp+0xa04,4,attr);put(h,K(8198a4c),mp+0xa08,8,0);inc(h,K(8198a50),K(ab41b34));
  put(h,K(8198a54),mp+0x970,4,0x22000000);put(h,K(8198a58),mp+0x974,4,attr);put(h,K(8198a5c),mp+0x978,8,0);inc(h,K(8198a60),K(ab41b34));
 }
 U opt=get(h,K(8198ae0),K(7a67044),4),initial=get(h,K(8198af8),K(700da10),8);put(h,K(8198afc),mp+0x960,8,initial);put(h,K(8198b00),mp+0x968,2,0);put(h,K(8198b04),mp+0x96a,2,0x42^((opt>>15)&2));put(h,K(8198b08),mp+0x96c,4,0);inc(h,K(8198b18),K(ab41b38));
 if(attr>>31){U v=get(h,K(8198b28),K(ab41b24),4);put(h,K(8198b28),K(ab41b24),4,v+1);if((uint32_t)(v+0xf0000001)<0xf0000002){U a[8]={K(ab41b24)};(void)call(h,K(8198b54),K(8738138),1,a);halt(h,4,K(8198b58),K(8198b58),0);}}
 unframe29(h,K(8198b44),0x10);
}
static void shared_lock(H*h,U lock,U ret){
 h->sp-=0x20;pairput(h,K(802dcc4),h->sp+0x10,h->x[29],ret);h->x[29]=h->sp+0x10;
 U mode=get(h,K(802dcd0),lock+0xa,2),thread=mrs(h,K(802dcd4),UINT64_C(0xd538d089));
 if(mode&0x40){U v=get(h,K(802dd00),thread+0x204,4);put(h,K(802dd08),thread+0x204,4,v+1);}
 else if(!get(h,K(802dcdc),thread+0x1a8,4)){pairput(h,K(802dcf0),h->sp,K(704e6c9),0x578);U a[8]={K(704e6d3)};(void)call(h,K(802dcfc),K(872d078),1,a);halt(h,4,K(802dd00),K(802dd00),0);}
 for(;;){U v=get(h,K(802dd0c),lock+8,4);if(v&0xd0000){h->x[29]=get(h,K(802dd44),h->sp+0x10,8);(void)get(h,K(802dd44),h->sp+0x18,8);h->sp+=0x20;U a[8]={lock,0};(void)call(h,K(802dd50),K(802dd54),3,a);return;}if(cas(h,K(802dd24),lock+8,4,v,(uint32_t)(v+1))==v)break;}
 h->x[29]=get(h,K(802dd30),h->sp+0x10,8);(void)get(h,K(802dd30),h->sp+0x18,8);h->sp+=0x20;
}
int vfs_shared_lock_reference(const mapper_bus *b,U lock,U sp,U fp,U ret,
 unsigned profile,vfs_mount_initialize_result *r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));
 H h={.b=b,.r=r,.sp=sp,.profile=profile};
 h.x[29]=fp;
 if(!setjmp(h.escape)){
  if(profile!=7)halt(&h,3,K(802dcbc),profile,0);
  shared_lock(&h,lock,ret);
  r->returned=1;r->stop=ret;r->sp=h.sp;
 }
 return (int)r->status;
}
static void busy(H*h,U mp){
 U saved[8]={h->x[24],h->x[23],h->x[22],h->x[21],h->x[20],h->x[19],h->x[29],K(81a2280)};h->sp-=0x40;
 for(unsigned i=0;i<8;i+=2){pairput(h,K(81a20b0)+i*2,h->sp+i*8,saved[i],saved[i+1]);}h->x[29]=h->sp+0x30;
 if(!(get(h,K(81a20c4),mp+0x7d,1)&1)){
  U thread=mrs(h,K(81a20dc),UINT64_C(0xd538d095));h->r->thread=thread;U token=get(h,K(81a20e8),thread+0x4a0,4);
  U old=cas(h,K(81a20f0),mp+0x20,8,0,token);if(old){U a[8]={mp+0x18,thread,0};(void)call(h,K(81a2150),K(802bd98),7,a);}
  U flags=get(h,old?K(81a2154):K(81a20fc),mp+0x7c,4);
  if(flags&2){U t=get(h,K(81a21b0),thread+0x4a0,4),v=cas(h,K(81a21bc),mp+0x20,4,t,0);if(v!=t)unlock(h,K(81a21e8),mp+0x18,thread,v,K(81a21ec));}
  else{token=get(h,K(81a2104),thread+0x4a0,4);old=cas(h,K(81a2110),mp+0x20,4,token,0);if(old!=token)unlock(h,K(81a2168),mp+0x18,thread,old,K(81a216c));
   shared_lock(h,mp+0x960,K(81a2124));flags=get(h,K(81a2124),mp+0x7c,2);if(flags&0x102){U a[8]={mp+0x960};(void)call(h,K(81a2134),K(802e72c),1,a);halt(h,4,K(81a2138),K(81a2138),0);}
  }
 }
 for(unsigned i=0;i<8;i+=2){(void)get(h,K(81a21cc)+(3-i/2)*4,h->sp+i*8,8);(void)get(h,K(81a21cc)+(3-i/2)*4,h->sp+i*8+8,8);}h->x[29]=saved[6];h->sp+=0x40;
}
/* Target strlcpy calls vector strlen and the actual short memcpy path. */
static void fsname(H*h,U dst,U src){
 U saved[6]={h->x[22],h->x[21],h->x[20],h->x[19],h->x[29],K(81a2344)};h->sp-=0x30;
 for(unsigned i=0;i<6;i+=2){pairput(h,K(8125fd0)+i*2,h->sp+i*8,saved[i],saved[i+1]);}h->x[29]=h->sp+0x20;
 frame29(h,K(7fc68c4),0x10,K(8125ff4));
 U aligned=src&~UINT64_C(15),len=0;unsigned char data[16],mask[16],indices[16];U v;
 for(unsigned j=0;j<2;j++){v=get(h,K(7fc68d0),aligned+j*8,8);for(unsigned z=0;z<8;z++)data[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<2;j++){v=get(h,K(7fc68d8),K(7fc6800)+j*8,8);for(unsigned z=0;z<8;z++)indices[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<2;j++){v=get(h,K(7fc68e4),K(7fc6810)-(src&15)+j*8,8);for(unsigned z=0;z<8;z++)mask[j*8+z]=(unsigned char)(v>>(8*z));}
 for(unsigned j=0;j<16;j++)data[j]|=mask[j];
 for(;;){unsigned best=255;for(unsigned j=0;j<16;j++){unsigned c=(data[j]?255:0)|indices[j];if(c<best)best=c;}if(best!=255){len=aligned-src+best;break;}aligned+=16;
  for(unsigned j=0;j<2;j++){v=get(h,K(7fc68f0),aligned+j*8,8);for(unsigned z=0;z<8;z++)data[j*8+z]=(unsigned char)(v>>(8*z));}}
 unframe29(h,K(7fc691c),0x10);
 U n=len+1;if(n>=16)n=15;
 frame29(h,K(7fc0a54),0x10,K(8126010)+(len+1>=16?0x1c:0));
 U offset=0;for(;offset+8<=n;offset+=8){v=get(h,K(7fc0af8),src+offset,8);put(h,K(7fc0afc),dst+offset,8,v);}
 for(;offset<n;offset++){v=get(h,K(7fc0b10),src+offset,1);put(h,K(7fc0b14),dst+offset,1,v);}unframe29(h,K(7fc0b24),0x10);
 if(len+1>=16)put(h,K(812602c),dst+15,1,0);
 for(unsigned i=0;i<6;i+=2){(void)get(h,K(8126034)+(2-i/2)*4,h->sp+i*8,8);(void)get(h,K(8126034)+(2-i/2)*4,h->sp+i*8+8,8);}h->x[29]=saved[4];h->sp+=0x30;
}
static void run(H*h,U ret){
 U mp=h->x[0],vf=h->x[21],dev=h->x[20];h->r->mount=mp;h->r->vfstable=vf;h->r->devname=dev;h->x[19]=mp;
 vector_copy(h,K(81a2234),K(81a2238),K(700ed90),mp+0x900,16);vector_copy(h,K(81a2240),K(81a2244),K(700eda0),mp+0x910,16);vector_copy(h,K(81a224c),K(81a2250),K(700dbf0),mp+0x920,8);
 put(h,K(81a2254),mp+0x928,4,0);put(h,K(81a2258),mp+0x9d0,8,0);put(h,K(81a2260),mp+0x9e0,4,2);put(h,K(81a2268),mp+0x990,8,63);put(h,K(81a226c),mp+0x988,4,0);
 locks(h,mp);busy(h,mp);
 put(h,K(81a2284),mp+0x40,8,0);put(h,K(81a2288),mp+0x48,8,mp+0x40);put(h,K(81a2290),mp+0x50,8,0);put(h,K(81a2294),mp+0x58,8,mp+0x50);put(h,K(81a229c),mp+0x60,8,0);put(h,K(81a22a0),mp+0x68,8,mp+0x60);
 if(!(h->profile&2))halt(h,3,K(81a22b0),UINT64_C(0xdac10a11),0);
 put(h,K(81a22b4),mp+0x30,8,vf);U ops=get(h,K(81a22b8),vf,8);put(h,K(81a22d0),mp+0x28,8,ops);put(h,K(81a22d8),mp+0x70,4,0x4001);put(h,K(81a22dc),mp+0x38,8,0);
 U flags=get(h,K(81a22e0),vf+0x20,4);put(h,K(81a22f4),mp+0x70,4,0x4001|(flags&0xdff0b7fe));
 U thread=mrs(h,K(81a22f8),UINT64_C(0xd538d096));h->r->thread=thread;U token=get(h,K(81a22fc),thread+0x4a0,4),old=cas(h,K(81a2308),K(ab86a90),8,0,token);
 if(old){U a[8]={K(ab86a88),thread,0};(void)call(h,K(81a23c0),K(802bd98),7,a);}
 U refs=get(h,K(81a2314),vf+0x1c,4);put(h,K(81a231c),vf+0x1c,4,refs+1);token=get(h,K(81a2320),thread+0x4a0,4);old=cas(h,K(81a2328),K(ab86a90),4,token,0);if(old!=token)unlock(h,K(81a23d4),K(ab86a88),thread,old,K(81a23d8));
 fsname(h,mp+0xd4,vf+8);put(h,K(81a234c),mp+0xe4,1,'/');
 for(unsigned i=0;i<1023;i++){U c=get(h,K(81a2354),dev+i,1);put(h,K(81a2358),mp+0x4e4+i,1,c);if(!c)break;}
 boundary(h,K(81a2370));boundary(h,K(81a2380));
 U a[8]={mp+0x9c8,0,K(7ad5d60)};U label=call(h,K(81a2380),K(8707c90),7,a);put(h,K(81a2384),mp+0x9c8,8,label);
 U b[8]={K(7a7a0b0),mp};(void)call(h,K(81a2394),K(871703c),3,b);
 for(unsigned i=0;i<4;i++){(void)get(h,K(81a239c)+i*4,h->sp+0x30-i*0x10,8);(void)get(h,K(81a239c)+i*4,h->sp+0x38-i*0x10,8);}h->sp+=0x40;h->r->value=mp;h->r->returned=1;h->r->stop=ret;
}
int vfs_mount_initialize_reference(const mapper_bus*b,const U x[31],U sp,U ret,U stop,unsigned profile,service_table_invoke_fn invoke,void*opaque,vfs_mount_initialize_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H h={.b=b,.r=r,.sp=sp,.boundary=stop,.profile=profile,.invoke=invoke,.opaque=opaque};if(x)memcpy(h.x,x,sizeof(h.x));
 if(!setjmp(h.escape)){if(profile!=7)halt(&h,3,K(81a222c),profile,0);run(&h,ret);r->sp=h.sp;}return(int)r->status;
}

