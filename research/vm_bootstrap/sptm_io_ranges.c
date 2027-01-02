/* Actual SPTM8A004 IO-table producer and explicit8A0F8 continuation ABI.
 * Allocation and qsort remain real pending calls; no successful service stub. */
#include "sptm_io_ranges.h"
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
#define ERR UINT64_C(0xffffffff)
typedef struct {U x[31],sp;} F;
typedef struct {const mapper_bus*b;sptm_io_ranges_result*r;U base;unsigned profile;jmp_buf escape;} H;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(n*8))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(n*8))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static U lp(H*h,U pc,U a){(void)get(h,pc,a,8);return get(h,pc,a+8,8);}
static void sign_return(H*h,F*f,U pc){
 if(h->profile==8){U value=f->sp;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,SPTM_HELPER_PACIBSP,pc,f->x[30],&value))halt(h,3,pc,UINT64_C(0xd503237f),0);h->r->actions++;f->x[30]=value;}
}
static void authenticate_return(H*h,U pc,U expected,U saved,U sp){
 if(h->profile==8){U value=sp;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,SPTM_HELPER_RETAB,pc,saved,&value))halt(h,3,pc,UINT64_C(0xd65f0fff),0);h->r->actions++;if(value!=expected)halt(h,4,value,value,0);}
}
static void pending(H*h,U pc,U target,unsigned mask,const U args[8]){service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};memcpy(c->arguments,args,8*sizeof(U));h->r->value=args[0];halt(h,4,target,target,0);}
static void dependency(H*h,U pc,U target){U args[8]={0};pending(h,pc,target,0,args);}
static void panic(H*h,U pc,U arg){U x[8]={arg};pending(h,pc,S(94a84),1,x);}
static U debug_helper(H*h,F*f,U entry){sptm_debug_header_result r;vm_sptm_debug_header_at_reference(h->b,h->base,entry,f->x,f->sp,f->x[30],h->profile,0,0,&r);h->r->reads+=r.reads;h->r->writes+=r.writes;h->r->actions+=r.actions;if(r.status){h->r->pending=r.pending;halt(h,r.status,r.stop,r.missing,r.width);}return r.value;}
static U compare(H*h,F*f,U a,U b){F c=*f;c.x[0]=a;c.x[1]=b;return debug_helper(h,&c,S(6dc94));}
static U property(H*h,F*f,U node,U name,U out,U sizeout,U base,U size){F c=*f;c.x[0]=node;c.x[1]=name;c.x[2]=out;c.x[3]=sizeout;c.x[4]=base;c.x[5]=size;return debug_helper(h,&c,S(726a0));}
/* Actual72610: skip a node's property records, with wrapper bounds. */
static U skip_properties(H*h,F*f,U wrapper,U node){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(72610));
 U sp=f->sp-16;pair(h,S(72614),sp,f->x[29],f->x[30]);U p=0;
 if(node){p=node+8;U base=get(h,S(72628),wrapper,8),size=get(h,S(72628),wrapper+8,8),end=base+size;
  if(p<base||end<p)dependency(h,S(7269c),S(79418));
  U count=get(h,S(7263c),node,4);if(!count)p=0;
  for(U i=0;i<count;i++){U n=p+36;if(n<base||end<n)dependency(h,S(7269c),S(79418));U len=get(h,S(72654),p+32,4),sum=p+len,rounded=sum+39;if(sum<p||rounded<sum)dependency(h,S(7269c),S(79418));p=rounded&~UINT64_C(3);}
  if(count&&(p<base||end<p))dependency(h,S(7269c),S(79418));
 }
 U saved=lp(h,node?S(72688):S(72694),sp);authenticate_return(h,node?S(7268c):S(72698),return_pc,saved,f->sp);return p;
}
/* Actual727C4 recursive child-subtree skip, used by directory lookup. */
static U skip_tree(H*h,F*f,U wrapper,U node){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(727c4));
 U sp=f->sp-0x30;pair(h,S(727c8),sp,f->x[22],f->x[21]);pair(h,S(727cc),sp+16,f->x[20],f->x[19]);pair(h,S(727d0),sp+32,f->x[29],f->x[30]);
 U base=get(h,S(727dc),wrapper,8),size=get(h,S(727dc),wrapper+8,8),p=node+8;if(p<base||base+size<p)dependency(h,S(72840),S(79418));
 F c=*f;c.sp=sp;c.x[29]=sp+32;c.x[19]=node;c.x[20]=wrapper;c.x[30]=S(727fc);p=skip_properties(h,&c,wrapper,node);
 if(p){U count=get(h,S(72804),node+4,4);if(count)for(unsigned i=0;;i++){c.x[21]=i;c.x[30]=S(72818);p=skip_tree(h,&c,wrapper,p);count=get(h,S(72820),node+4,4);if(i+1>=count)break;}}
 U saved=lp(h,S(72830),sp+32);lp(h,S(72834),sp+16);lp(h,S(72838),sp);authenticate_return(h,S(7283c),return_pc,saved,f->sp);return p;
}
/* Actual72440 path traversal; property and strcmp are the linked SPTM bodies. */
static U lookup(H*h,F*f,U wrapper,U start,U path,U output){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(72440));
 U sp=f->sp-0xb0;for(unsigned i=0;i<5;i++)pair(h,S(72448)+i*4,sp+0x60+i*16,f->x[i==4?29:26-i*2],f->x[i==4?30:25-i*2]);
 U guard=get(h,S(72468),S(fb40),8);put(h,S(7246c),sp+0x58,8,guard);for(unsigned j=0;j<4;j++)put(h,j<2?S(72474):S(72478),sp+(j<2?0x30:0x10)+(j&1)*16,8,0),put(h,j<2?S(72474):S(72478),sp+(j<2?0x38:0x18)+(j&1)*16,8,0);
 U value=ERR,node=0;F c=*f;c.sp=sp;c.x[29]=sp+0xa0;c.x[25]=sp+0x10;
 if(!wrapper)goto done;
 {U base=get(h,S(72484),wrapper,8),size=get(h,S(72484),wrapper+8,8);node=start?start:base;if(node<base||base+size<node)dependency(h,S(72608),S(79418));}
 {U ch=get(h,S(724a8),path,1);if(ch=='/'){ch=get(h,S(724b4),++path,1);if(!ch)goto found;}}
 for(;;){U i=0,ch=get(h,S(724cc),path,1),term;
  while(ch&&ch!='/'){if(i==63)break;put(h,S(724e4),sp+0x10+i,1,ch);i++;ch=get(h,S(724ec),path+i,1);}
  if(ch=='/'){path+=i+1;term=sp+0x10+i;}else if(i==63){term=sp+0x10;path+=i;}else{path+=i;term=sp+0x10+i;}
  put(h,S(72514),term,1,0);ch=get(h,S(72518),sp+0x10,1);
  if(!ch){if(!get(h,S(725bc),path,1))goto found;goto done;}
  put(h,S(72520),sp+8,8,0);U base=get(h,S(72528),wrapper,8),size=get(h,S(72528),wrapper+8,8);if(node+8<base||base+size<node+8)dependency(h,S(72608),S(79418));
  U count=get(h,S(7253c),node+4,4);if(!count)goto done;
  c.x[21]=wrapper;c.x[22]=node;c.x[19]=output;c.x[20]=path;c.x[30]=S(72550);U child=skip_properties(h,&c,wrapper,node);
  for(unsigned ordinal=1;;ordinal++){
   base=get(h,S(72558),wrapper,8);size=get(h,S(72558),wrapper+8,8);c.x[24]=child;c.x[26]=ordinal;c.x[23]=S(9a4f);c.x[30]=S(72570);
   if((unsigned)property(h,&c,child,S(9a4f),sp+8,sp+4,base,size)!=1)goto done;
   U name=get(h,S(72578),sp+8,8);c.x[30]=S(72584);if(!(unsigned)compare(h,&c,name,sp+0x10)){node=child;break;}
   count=get(h,S(72588),node+4,4);if(ordinal>=count)goto done;c.x[30]=S(725a0);child=skip_tree(h,&c,wrapper,child);
  }
  if(!node)goto done;
 }
 found:put(h,S(725fc),output,8,node);value=1;
 done:{U saved=get(h,S(725c8),sp+0x58,8),now=get(h,S(725d4),S(fb40),8);if(now!=saved)dependency(h,S(7260c),S(6dd18));}
 U saved=0;for(unsigned i=0;i<5;i++){U v=lp(h,S(725e0)+i*4,sp+0xa0-i*16);if(!i)saved=v;}
 authenticate_return(h,S(725f8),return_pc,saved,f->sp);
 return value;
}
static void range_error(H*h,F*f,unsigned kind,U ordinal,U address,U bytes){
 static const unsigned pc[]={0x8ac68,0x8ac84,0x8aca0,0x8acbc},arg[]={0xc649,0xc687,0xc6b0,0xc6de};U p=h->base+pc[kind];
 if(kind<2){pair(h,p+8,f->sp+8,ordinal,kind?bytes:address);put(h,p+12,f->sp,8,S(c670));}
 else{pair(h,p+8,f->sp+16,address,bytes);pair(h,p+12,f->sp,S(c670),ordinal);}
 panic(h,p+24,h->base+arg[kind]);
}
static void directory(H*h,F*f,U failed_pc,U failed_arg){
 put(h,failed_pc==S(8a01c)?S(8a004):S(8a15c),f->x[29]-0x58,8,0);F c=*f;c.x[30]=failed_pc+4;
 U rc=lookup(h,&c,f->x[22],0,S(d28f),f->x[29]-0x58);
 if((unsigned)rc!=1){if(failed_pc==S(8a174))put(h,S(8af78),f->sp,8,S(c749));panic(h,failed_pc==S(8a01c)?S(8ae00):S(8af84),failed_arg);}
}
static U ranges_property(H*h,F*f,unsigned second){
 put(h,second?S(8a180):S(8a02c),f->sp+0x68,8,0);put(h,second?S(8a184):S(8a030),f->x[29]-0x5c,4,0);
 U node=get(h,second?S(8a188):S(8a034),f->x[29]-0x58,8),base=get(h,second?S(8a18c):S(8a038),f->x[22],8),size=get(h,second?S(8a18c):S(8a038),f->x[22]+8,8);
 F c=*f;c.x[30]=second?S(8a1a4):S(8a050);U rc=property(h,&c,node,S(c63a),f->sp+0x68,f->x[29]-0x5c,base,size);
 if((unsigned)rc!=1&&second){put(h,S(8af90),f->sp,8,S(c749));panic(h,S(8af9c),S(c75d));}return rc;
}
static void before_allocate(H*h,F*f){
 directory(h,f,S(8a01c),S(c617));put(h,S(8a028),f->sp+0x48,8,f->x[25]);
 if((unsigned)ranges_property(h,f,0)!=1){h->r->stop=S(8a3e0);return;}
 U src=get(h,S(8a05c),f->sp+0x68,8);h->r->source=src;put(h,S(8a064),S(59138),4,0);U bytes=get(h,S(8a068),f->x[29]-0x5c,4);h->r->source_bytes=bytes;
 if(bytes<24){h->r->stop=S(8a3e0);return;}
 U count=bytes/24,high=get(h,S(8a08c),S(5bb48),8),low=get(h,S(8a094),S(5bb40),8);
 for(U i=0;i<count;i++){U a=get(h,S(8a09c),src+i*24,8);if(a&0x3fff)range_error(h,f,0,i,a,0);U n=get(h,S(8a0a8),src+i*24+8,8);if(n&0x3fff)range_error(h,f,1,i,a,n);if(a+n<a)range_error(h,f,2,i,a,n);if(a<high&&a+n>=low)range_error(h,f,3,i,a,n);put(h,S(8a0cc),S(59138),4,i+1);h->r->io_count=i+1;}
 U args[8]={2,(count*24+0x3fff)>>14,2};pending(h,S(8a0f4),S(87334),7,args);
}
static void after_allocate(H*h,F*f){
 U pa=f->x[0],va=0,flags=get(h,S(8a0f8),f->x[24],8);
 if(flags&0x100){U count=get(h,S(8a100),f->x[21]+0xa58,4);for(U i=0;i<count;i++){U row=S(a5a60)+i*24,first=get(h,S(8a120),row,8);if(pa<first)continue;U pages=get(h,S(8a12c),row+16,4);if(first+(pages<<14)<=pa)continue;va=get(h,S(8a13c),row+8,8)+(pa-first);break;}if(!va){U args[8]={pa};pending(h,S(8a148),S(8d558),1,args);}}
 else{U physical=get(h,S(8af30),S(5bb40),8),linear=get(h,S(8af34),f->x[20]+0x220,8);va=pa-physical+linear;}
 put(h,S(8a150),S(59130),8,va);h->r->io_ranges=va;U count=get(h,S(8a154),S(59138),4);h->r->io_count=count;
 if(!count){h->r->value=va;h->r->stop=S(8a3e0);return;}
 directory(h,f,S(8a174),S(c720));(void)ranges_property(h,f,1);U bytes=get(h,S(8a1ac),f->x[29]-0x5c,4);h->r->source_bytes=bytes;put(h,S(8a1b4),f->sp+0x40,8,f->x[28]);
 if(bytes>23){U src=get(h,S(8a1cc),f->sp+0x68,8),dest=get(h,S(8a1e0),S(59130),8);h->r->source=src;
  for(U i=0;i<bytes/24;i++){U a=get(h,S(8a1f4),src+i*24,8),b=get(h,S(8a1f4),src+i*24+8,8),c=get(h,S(8a1f8),src+i*24+16,8);pair(h,S(8a1fc),dest+i*24+8,b,c);put(h,S(8a200),dest+i*24,8,a);}va=dest;
 }else va=get(h,S(8a1c0),S(59130),8);
 count=get(h,S(8a214),S(59138),4);U args[8]={va,count,24,S(86660)};h->r->value=va;pending(h,S(8a230),S(6d014),15,args);
}
int vm_sptm_io_ranges_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_io_ranges_result*r){
 (void)invoke;(void)opaque;if(!r)return 4;memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.base=base,.profile=profile};H*h=&storage;F f={.sp=sp};if(x)memcpy(f.x,x,sizeof(f.x));r->value=f.x[0];
 if (setjmp(h->escape)) return (int)r->status;
 if (profile != 7 && profile != 8) halt(h, 3, entry, profile, 0);
 if (entry == S(8a004)) before_allocate(h, &f);
 else if (entry == S(8a0f8)) after_allocate(h, &f);
 else {
    if (entry == S(72440)) r->value = lookup(h, &f, f.x[0], f.x[1], f.x[2], f.x[3]);
    else if (entry == S(72610)) r->value = skip_properties(h, &f, f.x[0], f.x[1]);
    else if (entry == S(727c4)) r->value = skip_tree(h, &f, f.x[0], f.x[1]);
    else halt(h, 4, entry, entry, 0);
    r->stop = ret;
    r->returned = 1;
 }
 return (int)r->status;
}
int vm_sptm_io_ranges_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_io_ranges_result*r){
 return vm_sptm_io_ranges_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}

#include "sptm_io_ranges_state.inc"
