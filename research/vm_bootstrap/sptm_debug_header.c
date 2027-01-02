/* Real SPTM890A8 loader-region/debug-header producer on a new component Bus. */
#include "sptm_debug_header.h"
#include <setjmp.h>
#include <string.h>
typedef mapper_word U;
#define S(x) (h->base+UINT64_C(0x##x))
#define ERR UINT64_C(0xffffffff)
typedef struct {const mapper_bus*b;sptm_debug_header_result*r;unsigned profile;service_table_invoke_fn invoke;void*opaque;U base;jmp_buf escape;} H;
typedef struct {U x[31],sp;} F;
static void halt(H*h,unsigned s,U pc,U a,U n){h->r->status=s;h->r->stop=pc;h->r->missing=a;h->r->width=n;longjmp(h->escape,1);}
static U get(H*h,U pc,U a,unsigned n){U v=0;if(!h->b||!h->b->read||!h->b->read(h->b->opaque,pc,a,n,&v))halt(h,1,pc,a,n);h->r->reads++;return n<8?v&((UINT64_C(1)<<(8*n))-1):v;}
static void put(H*h,U pc,U a,unsigned n,U v){if(n<8)v&=(UINT64_C(1)<<(8*n))-1;if(!h->b||!h->b->write||!h->b->write(h->b->opaque,pc,a,n,v))halt(h,2,pc,a,n);h->r->writes++;}
static void pair(H*h,U pc,U a,U x,U y){put(h,pc,a,8,x);put(h,pc,a+8,8,y);}
static U lp(H*h,U pc,U a){(void)get(h,pc,a,8);return get(h,pc,a+8,8);}
static void sign_return(H*h,F*f,U pc){
 if(h->profile==8){U value=f->sp;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,SPTM_HELPER_PACIBSP,pc,f->x[30],&value))halt(h,3,pc,UINT64_C(0xd503237f),0);h->r->actions++;f->x[30]=value;}
}
static void authenticate_return(H*h,U pc,U expected,U saved,U sp){
 if(h->profile==8){U value=sp;if(!h->b||!h->b->action||!h->b->action(h->b->opaque,SPTM_HELPER_RETAB,pc,saved,&value))halt(h,3,pc,UINT64_C(0xd65f0fff),0);h->r->actions++;if(value!=expected)halt(h,4,value,value,0);}
}
static void pending(H*h,U pc,U target,U arg,unsigned mask){
 service_table_call*c=&h->r->pending;*c=(service_table_call){.pc=pc,.target=target,.return_pc=pc+4,.defined_argument_mask=mask};c->arguments[0]=arg;
 service_table_callee_result r={.status=4,.stop=target,.missing=target};if(h->invoke)h->invoke(h->opaque,c,&r);
 halt(h,r.status?r.status:4,r.stop?r.stop:target,r.missing?r.missing:target,r.width);
}
static void vector(H*h,U pc,U a,unsigned char data[16]){for(unsigned j=0;j<2;j++){U v=get(h,pc,a+8*j,8);for(unsigned i=0;i<8;i++)data[j*8+i]=(unsigned char)(v>>(8*i));}}
static U string_return(H*h,F*f,U expected,U pc,U value){authenticate_return(h,pc,expected,f->x[30],f->sp);return value;}
/* Actual6DC94 veneer ->6BE10 strcmp; scalar, aligned and unaligned vectors. */
static U strings(H*h,F*f,U a,U b){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(6be10));
 U mask=(unsigned)get(h,S(6be18),S(9c000),4)-16;
 for(;;){while(a&15){U av=get(h,S(6be28),a++,1),bv=get(h,S(6be2c),b++,1);if(av!=bv||!av)return string_return(h,f,return_pc,S(6be40),av-bv);}
  unsigned aligned=!(b&15);U remain=aligned?0:(-b)&mask;
  if(!aligned&&!remain){for(;;){U av=get(h,S(6be84),a++,1),bv=get(h,S(6be88),b++,1);if(av!=bv||!av)return string_return(h,f,return_pc,S(6be40),av-bv);if(!(a&15))break;}remain=mask;}
  for(;;){unsigned char av[16],bv[16],literal[16];vector(h,aligned?S(6beb0):S(6be60),a,av);a+=16;vector(h,aligned?S(6beb4):S(6be64),b,bv);b+=16;
   unsigned stopped=0;for(unsigned i=0;i<16;i++)if(av[i]!=bv[i]||!av[i]){stopped=1;break;}
   if(stopped){vector(h,S(6bed4),S(6be00),literal);unsigned lane=255;for(unsigned i=0;i<16;i++){unsigned n=((av[i]==bv[i]&&av[i])?255:0)|literal[i];if(n<lane)lane=n;}
    U x=get(h,S(6bee8),a-16+lane,1),y=get(h,S(6beec),b-16+lane,1);return string_return(h,f,return_pc,S(6bef4),x-y);}
   if(aligned)continue;
   remain-=16;if(!remain)break;
  }
  for(;;){U av=get(h,S(6be84),a++,1),bv=get(h,S(6be88),b++,1);if(av!=bv||!av)return string_return(h,f,return_pc,S(6be40),av-bv);if(!(a&15))break;}
 }
}
static void save_property(H*h,const F*f,U sp){for(unsigned i=0;i<6;i++){unsigned r=i<5?28-i*2:29;pair(h,S(726a4)+i*4,sp+i*16,f->x[r],f->x[i<5?r-1:30]);}}
static U property(H*h,F*f,U node,U name,U out,U sizeout,U base,U size){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(726a0));
 U sp=f->sp-0x60;save_property(h,f,sp);U value=ERR;
 if(node){U cur=node+8,end=base+size;if(cur<base||end<cur)goto bad;U count=get(h,S(726e4),node,4);if(count)for(unsigned i=0;;i++){
  if(cur<base||end<cur||cur+36<base||end<cur+36)goto bad;
  U payload=cur+36,n=get(h,S(72728),cur+32,4),limit=payload+n;if(payload<cur||limit<payload||limit<base||limit>end)goto bad;
  F child=*f;child.sp=sp;child.x[29]=sp+0x50;child.x[30]=S(72758);
  if(!strings(h,&child,cur,name)){put(h,S(727ac),out,8,payload);n=get(h,S(727b0),cur+32,4);put(h,S(727b4),sizeout,4,n);value=1;break;}
  n=get(h,S(7275c),cur+32,4);U next=cur+n,rounded=next+39;if(next<cur||rounded<next)goto bad;cur=rounded&~UINT64_C(3);count=get(h,S(72780),node,4);if((unsigned)(i+1)>=count)break;
 }}
 U saved=0;for(unsigned i=0;i<6;i++){U v=lp(h,S(72790)+i*4,sp+0x50-i*16);if(!i)saved=v;}
 authenticate_return(h,S(727a8),return_pc,saved,f->sp);
 return value;
 bad:pending(h,S(727c0),S(79418),node,0);return 0;
}
static U required(H*h,F*f,U name,U required_flag){
 U return_pc=f->x[30];F own=*f;f=&own;sign_return(h,f,S(72858));
 U sp=f->sp-0x50;pair(h,S(72860),sp+0x30,f->x[20],f->x[19]);pair(h,S(72864),sp+0x40,f->x[29],f->x[30]);
 U node=get(h,S(72874),S(586f8),8);if(!node){pending(h,S(728e8),S(94a84),S(6b1e),1);return 0;}
 put(h,S(72880),sp+0x28,8,0);put(h,S(72884),sp+0x24,4,0);
 U wrapper=get(h,S(7288c),S(589a0),8),base=get(h,S(72890),wrapper,8),size=get(h,S(72890),wrapper+8,8);F child=*f;child.sp=sp;child.x[29]=sp+0x40;child.x[30]=S(728a4);child.x[19]=name;child.x[20]=required_flag;
 U rc=property(h,&child,node,name,sp+0x28,sp+0x24,base,size),value=0;
 if((unsigned)rc!=1&&required_flag){pair(h,S(728f4),sp+8,rc,name);put(h,S(728f8),sp,8,S(6b5e));pending(h,S(72904),S(94a44),S(6b34),1);}
 if((unsigned)rc==1){U n=get(h,S(728c0),sp+0x24,4);if(n!=16){pair(h,S(72910),sp+8,name,n);put(h,S(72914),sp,8,S(6b5e));pending(h,S(72920),S(94a84),S(8146),1);}value=get(h,S(728cc),sp+0x28,8);}
 U saved=lp(h,S(728d0),sp+0x40);lp(h,S(728d4),sp+0x30);authenticate_return(h,S(728dc),return_pc,saved,f->sp);return value;
}
static U translate(H*h,F*f,U pa,unsigned i){
 static const unsigned flags_pc[]={0x890b8,0x8916c,0x89214,0x89314},count_pc[]={0x890c0,0x89174,0x8921c,0x89320},base_pc[]={0x890e4,0x89194,0x8923c,0x89340},pages_pc[]={0x890f0,0x891a0,0x89248,0x8934c},va_pc[]={0x89100,0x891b0,0x89258,0x8935c},fallback[]={0x8910c,0x891bc,0x89264,0x89374};
 U prefix=h->base,flags=get(h,prefix+flags_pc[i],f->x[21],8);
 if(!(flags&0x100)){static const unsigned pa_pc[]={0x89bf4,0x89c0c,0x89c20,0x89d48},linear_pc[]={0x89bf8,0x89c10,0x89c24,0x89d4c};U first=get(h,prefix+pa_pc[i],i==3?S(5bb40):f->x[23]+0xb40,8),va=get(h,prefix+linear_pc[i],f->x[24]+0x220,8);return pa-first+va;}
 U count=get(h,prefix+count_pc[i],f->x[27]+0xa58,4);
 for(U j=0;j<count;j++){U row=S(a5a60)+j*24,first=get(h,prefix+base_pc[i],row,8);if(pa<first)continue;U pages=get(h,prefix+pages_pc[i],row+16,4);if(first+(pages<<14)<=pa)continue;return get(h,prefix+va_pc[i],row+8,8)+(pa-first);}
 pending(h,prefix+fallback[i],S(8d558),pa,1);return 0;
}
static void region_store(H*h,U address,U value,unsigned i){
 static const unsigned pcs[3][8]={{0x8911c,0x89124,0x8912c,0x89134,0x8913c,0x89144,0x8914c,0x89154},{0x891c4,0x891cc,0x891d4,0x891dc,0x891e4,0x891ec,0x891f4,0x891fc},{0x89268,0x89270,0x89278,0x89280,0x89288,0x89294,0x8929c,0x892a4}};
 static const unsigned order[]={0,5,3,2,1,4,7,6};for(unsigned j=0;j<8;j++)put(h,h->base+pcs[i][j],address+order[j],1,value>>(8*order[j]));h->r->images_published++;
}
static void regions(H*h,F*f){
 static const unsigned names[]={0x66ec,0x66f4,0x66fe},ret[]={0x890b4,0x89168,0x89210},load[]={0x890b4,0x89168,0x89210};U value=0;
 for(unsigned i=0;i<3;i++){F child=*f;child.x[30]=h->base+ret[i];U name=i?h->base+names[i]:f->x[0];U p=required(h,&child,name,1);value=translate(h,f,get(h,h->base+load[i],p,8),i);region_store(h,S(65010)+i*8,value,i);}
 put(h,S(892a8),S(65009),1,0);put(h,S(892b0),S(65008),1,3);put(h,S(892b4),S(6500b),1,0);put(h,S(892b8),S(6500a),1,0);
 U node=get(h,S(892c0),S(586f8),8);if(!node){halt(h,4,S(89c34),S(89c34),0);}
 put(h,S(892c8),f->sp+0x48,8,0);put(h,S(892cc),f->sp+0x44,4,0);U wrapper=get(h,S(892d4),S(589a0),8),base=get(h,S(892d8),wrapper,8),size=get(h,S(892d8),wrapper+8,8);
 F child=*f;child.x[30]=S(892f4);U rc=property(h,&child,node,S(6705),f->sp+0x48,f->sp+0x44,base,size);value=0;
 if((unsigned)rc==1){U n=get(h,S(892fc),f->sp+0x44,4);if(n!=16)halt(h,4,S(89d2c),S(89d2c),0);U p=get(h,S(89308),f->sp+0x48,8);if(p)value=translate(h,f,get(h,S(89310),p,8),3);}
 put(h,S(89380),S(65028),8,value);h->r->value=value;h->r->stop=S(89384);
}
int vm_sptm_debug_header_at_reference(const mapper_bus*b,U base,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_debug_header_result*r){
 if(!r)return 4;
 memset(r,0,sizeof(*r));H storage={.b=b,.r=r,.profile=profile,.invoke=invoke,.opaque=opaque,.base=base};H*h=&storage;r->header=S(65000);F f={.sp=sp};if(x)memcpy(f.x,x,sizeof(f.x));
 if(!setjmp(h->escape)){if(profile!=7&&profile!=8)halt(h,3,entry,profile,0);
  if(entry==S(890a8))regions(h,&f);
  else if(entry==S(75e6c)){put(h,S(75e74),f.x[9]+0x60,8,S(65000));r->args=f.x[9];r->value=f.x[0];r->stop=S(75e78);}
  else if(entry==S(726a0)){r->value=property(h,&f,f.x[0],f.x[1],f.x[2],f.x[3],f.x[4],f.x[5]);r->stop=ret;r->returned=1;}
  else if(entry==S(72858)){r->value=required(h,&f,f.x[0],f.x[1]);r->stop=ret;r->returned=1;}
  else if(entry==S(6be10)||entry==S(6dc94)){r->value=strings(h,&f,f.x[0],f.x[1]);r->stop=ret;r->returned=1;}
  else halt(h,4,entry,entry,0);
 }
 return(int)r->status;
}
int vm_sptm_debug_header_reference(const mapper_bus*b,U entry,const U x[31],U sp,U ret,unsigned profile,service_table_invoke_fn invoke,void*opaque,sptm_debug_header_result*r){
 return vm_sptm_debug_header_at_reference(b,UINT64_C(0xfffffff027000000),entry,x,sp,ret,profile,invoke,opaque,r);
}
