/* XNU10063.141.1 vm_resident.c: vm_page_init and release_startup.
 * The oracle's finite case adds array index1, ppnum0x1235; no low/secluded
 * capacity exists. Queue packing follows vm_page.h's arm64 48-byte layout. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);int(*call)(U,U*,unsigned,U*);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
static uint32_t packed(U p,U begin,U end){
 return p>=begin&&p<end?(uint32_t)((p-begin)/48)|0x80000000u:(uint32_t)((p-B)>>6);
}
int vm_page_finite_colors(API*api){
 U boot,ch,at,n=0;R(B+0x7ad5568,8,boot);at=boot+0x6c;
 const char key[]=" colors=";unsigned matched=0;
 for(;;){R(at++,1,ch);if(!ch)return 2;
  if(ch==(unsigned char)key[matched]){if(++matched==sizeof(key)-1)break;}else matched=0;
 }
 for(;;){R(at++,1,ch);if(!ch||ch==' ')break;if(ch<'0'||ch>'9')return 2;n=n*10+ch-'0';}
 if(!n)n=1;if(n>128)n=128;if(n&(n-1))n=32;
 W(B+0xab814e8,4,n);W(B+0xab60ef0,4,n-1);W(B+0xab5dbe4,4,n*4);return 0;
}
int vm_page_finite_release(API*api,U page,U ppnum){
 U begin,end,array,first,color,count,lo,limit,secluded,target;
 R(B+0x79d88e0,8,begin);R(B+0xab81af0,8,end);R(B+0x79d68f8,8,array);R(B+0xab81af8,4,first);
 if(page!=array+48||page<begin||page>=end||ppnum!=first+1)return 2;
 /* vm_page_bootstrap: initialize all128 statically reserved color heads. */
 W(B+0xab5ddf8,4,0);W(B+0xab5de00,8,B+0xab5de00);W(B+0xab5de08,8,B+0xab5de00);
 for(unsigned c=0;c<128;c++){
  U q=B+0xab5de40+(U)c*64;uint32_t self=packed(q,begin,end);
  W(q,4,self);W(q+4,4,self);
 }
 /* vm_page_init's target literal is offset=-1, busy=1, all else zero. */
 for(unsigned j=0;j<48;j+=8)W(page+j,8,j==24?UINT64_MAX:j==40?UINT64_C(1)<<32:0);
 R(B+0xaba0fbc,4,lo);R(B+0xab5dbc4,4,limit);
 R(B+0xaba0bf0,4,secluded);R(B+0xaba0bec,4,target);
 if(lo<limit||secluded<target)return 2;
 W(page+36,4,0x30000);R(B+0xaba0fa4,4,count);W(B+0xaba0fa4,4,count+1);
 R(B+0xab60ef0,4,color);U q=B+0xab5de40+(ppnum&color)*64,tail;
 uint32_t self=packed(q,begin,end),p=packed(page,begin,end);R(q+4,4,tail);
 if(tail!=self)return 2;
 W(q,4,p);W(page,4,self);W(page+4,4,self);W(q+4,4,p);
 return 0;
}
