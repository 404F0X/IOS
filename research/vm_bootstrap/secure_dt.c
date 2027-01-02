/* Structured 21G93 SecureDT helpers. Source algorithm: device_tree.c.
 * All tree, runtime-global, stack and string accesses retain target PCs.
 * Initialization publishes through the same Bus; no host query result,
 * allocator result, or native boot state is manufactured here. */
#include "secure_dt.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define ROOT K(7ad53d8)
#define END K(7ad53e8)
#define GUARD K(ab4d000)
#define ERROR UINT64_C(0xffffffff)
typedef struct {const mapper_bus*b;secure_dt_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;jmp_buf fault;} H;
typedef struct {U x[31],sp;} F;
static void stop(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->fault,1);}
static U rd(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))stop(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void wr(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))stop(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){wr(h,pc,a,8,x);wr(h,pc,a+8,8,y);}
static void load_pair(H*h,U pc,U a){(void)rd(h,pc,a,8);(void)rd(h,pc,a+8,8);}
static void pac(H*h,U pc){if(!(h->profile&4))stop(h,3,pc,UINT64_C(0xd503237f),8);}
static void pending(H*h,U pc,U target,U message,unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};c->arguments[0]=message;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};int ok=h->invoke?h->invoke(h->opaque,c,&r):0;
 if(!ok||r.status||!r.returned)stop(h,r.status?r.status:4,r.stop?r.stop:target,r.missing,r.width);
 stop(h,4,pc+4,pc+4,0); /* Neither panic nor stack_chk_fail has a returning ABI. */
}
static void panic_args(H*h,U sp,U pair_pc,U values_pc,U first,U second,U line,U call_pc,U format){
 pair(h,pair_pc,sp+0x10,K(70af825),line);pair(h,values_pc,sp,first,second);pending(h,call_pc,K(872d078),format,1);
}
static int outside(U p,U start,U end){return p<start||p>end;}
static int add_overflow(U a,U b,U*out){*out=a+b;return *out<a;}
static U strings(H*h,U a,U b){
 for(;;){U av=rd(h,K(8125b8c),a,1),bv=rd(h,K(8125b94),b,1);
  if(av!=bv)return (uint32_t)((int)(int8_t)av-(int)(int8_t)bv);
  if(!av)return 0;
  a++;b++;
 }
}
static void save_six(H*h,F*f,U sp,U offset,U first_pc){
 for(unsigned i=0;i<6;i++){unsigned reg=i<5?28-i*2:29;pair(h,first_pc+i*4,sp+offset+i*16,f->x[reg],f->x[i<5?reg-1:30]);}
}
static void restore_six(H*h,U sp,U offset,U first_pc){for(unsigned i=0;i<6;i++)load_pair(h,first_pc+i*4,sp+offset-i*16);}
static F nested(const F*f,U sp,U fp,U ret){F child=*f;child.sp=sp;child.x[29]=fp;child.x[30]=ret;return child;}
/* The recursive FindEntry worker advances the global cursor even on a
 * non-match.  The caller resets the cursor to the root for every search.
 * Unsupported error handlers are left at their individual branch targets. */
static U find_entry(H*h,F*f,U key,U value,U output){
 const U current=K(abf8468);
 pac(h,K(8700834));
 U sp=f->sp-0x80;
 save_six(h,f,sp,0x20,K(870083c));
 U node=rd(h,K(870085c),current,8);
 U start=rd(h,K(8700864),ROOT,8),end=rd(h,K(870086c),END,8);
 U header=node+8,result=ERROR;
 if(outside(header,start,end))stop(h,4,K(8700a30),header,0);
 if(!rd(h,K(8700880),node,4))goto done;
 wr(h,K(8700898),current,8,header);
 uint32_t index=0;
 do{
  U p=rd(h,K(87008b0),current,8);
  start=rd(h,K(87008b4),ROOT,8);
  end=rd(h,K(87008b8),END,8);
  if(outside(p,start,end))stop(h,4,K(87009b0),p,0);
  U payload=p+36,limit;
  if(outside(payload,start,end))stop(h,4,K(87009cc),payload,0);
  uint32_t n=(uint32_t)rd(h,K(87008e0),p+32,4);
  if(payload<p||add_overflow(payload,n,&limit))stop(h,4,K(87009e8),p,0);
  if(outside(limit,start,end))stop(h,4,K(8700a0c),limit,0);
  wr(h,K(8700910),current,8,payload+((n+3u)&~3u));
  if(!strings(h,p,key)&&(!value||!strings(h,payload,value))){
   wr(h,K(8700934),output,8,node);
   if(header<rd(h,K(8700938),ROOT,8)||header>rd(h,K(8700944),END,8))
    stop(h,4,K(8700a34),header,0);
   result=1;
   goto done;
  }
  index++;
 }while(index<rd(h,K(87008a4),node,4));
 if(rd(h,K(8700958),node+4,4)){
  uint32_t i=0;
  do{
   F child=nested(f,sp,sp+0x70,K(8700974));
   child.x[19]=output;child.x[20]=value;child.x[21]=key;child.x[22]=i;
   child.x[23]=header;child.x[24]=node;child.x[25]=child.x[26]=K(7ad5000);
   child.x[27]=K(abf8000);child.x[28]=index;
   if(find_entry(h,&child,key,value,output)==1){result=1;break;}
   i++;
  }while(i<rd(h,K(8700980),node+4,4));
 }
done:
 restore_six(h,sp,0x70,K(8700990));
 return result;
}
static U skip_properties(H*h,F*f,U entry){
 pac(h,K(8700c70));U sp=f->sp-0x30;pair(h,K(8700c78),sp+0x20,f->x[29],f->x[30]);U value=0;
 if(entry){
  U start=rd(h,K(8700c8c),ROOT,8),end=rd(h,K(8700c94),END,8),cursor=entry+8;
  if(outside(cursor,start,end))goto bad_cursor;
  U count=rd(h,K(8700ca8),entry,4);
  if(count){
   do{
    U header=cursor+36;
    if(outside(header,start,end)){U last=rd(h,K(8700d08),END,8);panic_args(h,sp,K(8700d18),K(8700d1c),header,last,0x41,K(8700d28),K(70af851));}
    U length=rd(h,K(8700cc0),cursor+32,4),sum,next;int first=add_overflow(cursor,length,&sum),second=add_overflow(sum,39,&next);
    if(first||second){length=rd(h,K(8700d2c),cursor+32,4);panic_args(h,sp,K(8700d3c),K(8700d40),cursor,length,0x75,K(8700d4c),K(70af8a1));}
    cursor=next&~UINT64_C(3);
   }while(--count);
   if(outside(cursor,start,end))goto bad_cursor;
   value=cursor;
  }
  goto done;
 bad_cursor:{U last=rd(h,K(8700d50),END,8);panic_args(h,sp,K(8700d5c),K(8700d60),cursor,last,0x41,K(8700d28),K(70af851));}
 }
 done:load_pair(h,K(8700cfc),sp+0x20);return value;
}
static U skip_tree(H*h,F*f,U entry){
 pac(h,K(8700f14));U sp=f->sp-0x40;pair(h,K(8700f1c),sp+0x20,f->x[20],f->x[19]);pair(h,K(8700f20),sp+0x30,f->x[29],f->x[30]);
 U start=rd(h,K(8700f2c),ROOT,8),end=rd(h,K(8700f34),END,8),header=entry+8;
 if(outside(header,start,end)){U last=rd(h,K(8700f84),END,8);panic_args(h,sp,K(8700f94),K(8700f98),header,last,0x41,K(8700fa4),K(70af851));}
 F child=nested(f,sp,sp+0x30,K(8700f50));child.x[19]=entry;U cursor=skip_properties(h,&child,entry);
 if(cursor){
  U count=rd(h,K(8700f54),entry+4,4);
  if(count){uint32_t index=0;do{child=nested(f,sp,sp+0x30,K(8700f64));child.x[19]=entry;child.x[20]=index;cursor=skip_tree(h,&child,cursor);index++;count=rd(h,K(8700f68),entry+4,4);if(index>=count)break;}while(1);}
 }
 load_pair(h,K(8700f74),sp+0x30);load_pair(h,K(8700f78),sp+0x20);return cursor;
}
static void property_pointer_panic(H*h,U sp,U pointer){U end=rd(h,K(8700e98),END,8);panic_args(h,sp,K(8700ea8),K(8700eac),pointer,end,0x41,K(8700ee8),K(70af851));}
static void property_end_panic(H*h,U sp,U pointer){U end=rd(h,K(8700ec8),END,8);panic_args(h,sp,K(8700ed8),K(8700edc),pointer,end,0x41,K(8700ee8),K(70af851));}
static U property(H*h,F*f,U entry,U name,U output,U size_output,U start,U region_size){
 pac(h,K(8700d6c));U sp=f->sp-0x80;save_six(h,f,sp,0x20,K(8700d74));U value=ERROR;
 if(entry){
  U cursor=entry+8,end=start+region_size;
  if(cursor<start)property_pointer_panic(h,sp,cursor);
  if(end<cursor)property_pointer_panic(h,sp,cursor);
  U count=rd(h,K(8700db4),entry,4);
  if(count){uint32_t index=0;for(;;){
   if(outside(cursor,start,end))property_pointer_panic(h,sp,cursor);
   U payload=cursor+36;
   if(outside(payload,start,end))property_end_panic(h,sp,payload);
   U length=rd(h,K(8700df8),cursor+32,4),limit;int first=payload<cursor,second=add_overflow(payload,length,&limit);
   if(first||second){length=rd(h,K(8700eb8),cursor+32,4);panic_args(h,sp,K(8700efc),K(8700f00),cursor,length,0x4e,K(8700f0c),K(70af8a1));}
   if(outside(limit,start,end))property_end_panic(h,sp,limit);
   if(!strings(h,cursor,name)){
    wr(h,K(8700e80),output,8,payload);length=rd(h,K(8700e84),cursor+32,4);wr(h,K(8700e88),size_output,4,length);value=1;break;
   }
   length=rd(h,K(8700e2c),cursor+32,4);U sum,next;first=add_overflow(cursor,length,&sum);second=add_overflow(sum,39,&next);
   if(first||second){length=rd(h,K(8700eec),cursor+32,4);panic_args(h,sp,K(8700efc),K(8700f00),cursor,length,0x75,K(8700f0c),K(70af8a1));}
   cursor=next&~UINT64_C(3);index++;count=rd(h,K(8700e50),entry,4);if(index>=count)break;
  }}
 }
 restore_six(h,sp,0x70,K(8700e60));return value;
}
static void lookup_saved(F*child,U out,U path,U current,U sibling,U index,U buffer){
 child->x[19]=out;child->x[20]=path;child->x[21]=current;child->x[22]=K(70afc9f);child->x[23]=sibling;child->x[24]=K(7ad5000);child->x[25]=K(7ad5000);child->x[26]=buffer;child->x[27]=index;
}
static U lookup(H*h,F*f,U search,U path,U output){
 pac(h,K(8700a50));U sp=f->sp-0xe0,fp=sp+0xd0,buffer=sp+0x30;save_six(h,f,sp,0x80,K(8700a58));
 U guard=rd(h,K(8700a7c),GUARD,8);wr(h,K(8700a80),fp-0x58,8,guard);
 for(unsigned j=0;j<32;j+=8)wr(h,K(8700a88),sp+0x50+j,8,0);
 for(unsigned j=0;j<32;j+=8)wr(h,K(8700a8c),sp+0x30+j,8,0);
 U value=ERROR,current=0;
 if(!rd(h,K(8700a94),K(7ad53f0),4))goto done;
 U start=rd(h,K(8700aa0),ROOT,8);current=search?search:start;U end=rd(h,K(8700ab0),END,8);
 if(outside(current,start,end)){end=rd(h,K(8700c4c),END,8);panic_args(h,sp,K(8700c5c),K(8700c60),current,end,0x41,K(8700c6c),K(70af851));}
 U byte=rd(h,K(8700ac8),path,1);
 if(byte=='/'){path++;byte=rd(h,K(8700ad4),path,1);if(!byte)goto found;}
 for(;;){
  U index=0,terminator=buffer;byte=rd(h,K(8700aec),path,1);
  while(byte){
   if(byte=='/'){path+=index+1;terminator=buffer+index;goto component;}
   if(index==63){path+=index;terminator=buffer;goto component;}
   wr(h,K(8700b04),buffer+index,1,byte);index++;byte=rd(h,K(8700b0c),path+index,1);
  }
  terminator=buffer+index;path+=index;
 component:wr(h,K(8700b34),terminator,1,0);
  if(!rd(h,K(8700b38),buffer,1)){if(!rd(h,K(8700bdc),path,1))goto found;goto done;}
  wr(h,K(8700b40),sp+0x28,8,0);start=rd(h,K(8700b44),ROOT,8);end=rd(h,K(8700b48),END,8);U header=current+8;
  if(outside(header,start,end)){end=rd(h,K(8700c30),END,8);panic_args(h,sp,K(8700c40),K(8700c44),header,end,0x41,K(8700c6c),K(70af851));}
  if(!rd(h,K(8700b5c),current+4,4))goto done;
  F child=nested(f,sp,fp,K(8700b6c));lookup_saved(&child,output,path,current,f->x[23],f->x[27],buffer);U sibling=skip_properties(h,&child,current),which=1;
  for(;;){
   start=rd(h,K(8700b74),ROOT,8);end=rd(h,K(8700b78),END,8);
   child=nested(f,sp,fp,K(8700b94));lookup_saved(&child,output,path,current,sibling,which,buffer);
   if(property(h,&child,sibling,K(70afc9f),sp+0x28,sp+0x24,start,end-start)!=1)goto done;
   U name=rd(h,K(8700b9c),sp+0x28,8);
   if(!strings(h,name,buffer)){current=sibling;if(!sibling)goto done;break;}
   U count=rd(h,K(8700bac),current+4,4);if(which>=count)goto done;
   child=nested(f,sp,fp,K(8700bc0));lookup_saved(&child,output,path,current,sibling,which,buffer);sibling=skip_tree(h,&child,sibling);which++;
  }
 }
 found:wr(h,K(8700c20),output,8,current);value=1;
 done:{U saved=rd(h,K(8700be8),fp-0x58,8),live=rd(h,K(8700bf4),GUARD,8);if(saved!=live)pending(h,K(8700c2c),K(7fc826c),0,0);}
 restore_six(h,sp,0xd0,K(8700c00));return value;
}
static U init(H*h,F*f,U entry){
 U base=f->x[8],size=f->x[9];if(entry==K(8702f1c)){base=rd(h,K(8702f24),K(7ad5560),8);size=rd(h,K(8702f28),K(7ad5570),8);}
 U end=base+size;
 if(end<base)panic_args(h,f->sp,K(870321c),K(8703220),base,size,0xef,K(870322c),K(70af7fb));
 wr(h,K(8702f38),ROOT,8,base);wr(h,K(8702f40),K(7ad53e0),8,size);wr(h,K(8702f4c),END,8,end);wr(h,K(8702f5c),K(7ad53f0),4,base!=0);return f->x[0];
}
int vm_secure_dt_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,secure_dt_result*r){
 memset(r,0,sizeof(*r));r->stop=(entry==K(8702f1c)||entry==K(8702f2c))?K(8702f60):ret;H h={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque};F f={.sp=sp};memcpy(f.x,x,sizeof(f.x));if(setjmp(h.fault))return (int)r->status;
 if(entry==K(8700a50))r->value=lookup(&h,&f,x[0],x[1],x[2]);
 else if(entry==K(8700834))r->value=find_entry(&h,&f,x[0],x[1],x[2]);
 else if(entry==K(8700d6c))r->value=property(&h,&f,x[0],x[1],x[2],x[3],x[4],x[5]);
 else if(entry==K(8700c70))r->value=skip_properties(&h,&f,x[0]);
 else if(entry==K(8700f14))r->value=skip_tree(&h,&f,x[0]);
 else if(entry==K(8125b88))r->value=strings(&h,x[0],x[1]);
 else if(entry==K(87007fc))r->value=1;
 else if(entry==K(8702f1c)||entry==K(8702f2c))r->value=init(&h,&f,entry);
 else stop(&h,4,entry,entry,0);
 r->returned=1;return 0;
}
