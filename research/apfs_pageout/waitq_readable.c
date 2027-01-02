/* XNU10063.141.1 waitq_bootstrap sizing before real kmem allocation.
 * This finite oracle accepts the explicit positive numeric wqsize boot input.
 * It returns at the actual allocator resource boundary, without a queue. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);int(*call)(U,U*,unsigned,U*);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
int waitq_bootstrap_pending(API*api,U*queues,U*allocation){
 U bootargs,ch,bytes=0,at;R(B+0x7ad5568,8,bootargs);at=bootargs+0x6c;
 const char name[]="wqsize=";
 for(unsigned j=0;j<sizeof(name)-1;j++){R(at++,1,ch);if(ch!=(unsigned char)name[j])return 2;}
 unsigned digits=0;
 for(;;){R(at++,1,ch);if(!ch)break;if(ch<'0'||ch>'9'||digits++>=18)return 2;bytes=bytes*10+ch-'0';}
 if(!digits||bytes<24)return 2;
 U available=bytes/24,n=1;
 while(n<=available/2)n*=2;
 if(n>UINT32_MAX)return 2;
 W(B+0x79d3a68,4,n);bytes=(n*24+0x3fff)&~UINT64_C(0x3fff);
 *queues=n;*allocation=bytes;
 U map,ret[2]={0,0};R(B+0x7ad2798,8,map);
 U args[]={map,bytes,0,0x100103,0x11,0};
 if(api->call(B+0x80c8148,args,6,ret))return 1;
 return 2; /* Publication/initialization follows only a real allocator return. */
}
