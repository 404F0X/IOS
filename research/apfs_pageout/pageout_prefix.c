/* Target-bound readable UPL-present path through cluster_pageout dispatch.
 * Complete operation (all 541 words, including UPL-less loop/error tails) is
 * built separately from immutable words. This semantic oracle covers the
 * exercised ordinary UPL path, not those unexercised tails.
 */
#include <stdint.h>
#include <setjmp.h>
#include <stddef.h>
typedef uint64_t u64;
typedef int (*read_fn)(u64,unsigned,u64*);
typedef int (*call_fn)(u64,const u64*,unsigned,u64*);
struct api { read_fn read; call_fn call; };
static _Thread_local struct api *api;
static _Thread_local jmp_buf stopped;
static u64 get(u64 p,unsigned n) { u64 v=0;if(api->read(p,n,&v))longjmp(stopped,1);return v; }
static u64 call(u64 pc,u64 a,u64 b,u64 c,u64 d,u64 e,u64 f,u64 g,unsigned n) {
 u64 args[]={a,b,c,d,e,f,g},v=0;
 if(api->call(pc,args,n,&v))longjmp(stopped,1);return v;
}
#define BASE UINT64_C(0xfffffe0000000000)
#define S(pc,a,b,c,d,e,f,g,n) call(BASE+pc,a,b,c,d,e,f,g,n)
/* Returns1 on a dependency boundary,0 on actual completed early return.
 * Result is only written for a completed return; caller sentinel survives stop.
 */
int apfs_upl_prefix(struct api *a,u64 record,u64 scratch,u64 *result) {
 api=a;if(setjmp(stopped))return 1;
 u64 vp=get(record+8,8),upl=get(record+16,8);
 u64 mount=S(0x81d0fb0,vp,0,0,0,0,0,0,1);
 u64 volume=S(0x81cff4c,mount,0,0,0,0,0,0,1);
 u64 node=S(0x81d10b0,vp,0,0,0,0,0,0,1);
 u64 initial_flags=get(node+0x98,8);
 /* Optional tracing callback and rare alternative branches remain explicit
  * semantic boundaries in this finite oracle; original-word body has them. */
 if(get(volume+0x2170,8))return 2;
 if(get(volume+0x354,4)||(get(node+0x98,8)&UINT64_C(0xc00000000000))) {*result=30;return 0;}
 if(get(record+8,8)==get(volume+0x3e0,8)){*result=0;return 0;}
 u64 flags=get(node+0x98,8);
 if(flags&(UINT64_C(1)<<39)){*result=1;return 0;}
 if(get(node+0x69,1)&8){*result=45;return 0;}
 if(flags&(UINT64_C(1)<<37))return 2;
 int recycle=S(0x81d1134,vp,0,0,0,0,0,0,1);
 if(recycle&&(!upl||!(get(record+0x30,1)&2)))return 2;
 if(get(node+0x6a,1)&8)return 2;
 if(!upl||S(0x81d1104,vp,0,0,0,0,0,0,1))return 2;
 S(0x802dcbc,node+0xa0,0,0,0,0,0,0,1);
 if(get(node+0x98,1)&16){S(0x802e8ac,node+0xa0,0,0,0,0,0,0,1);return 2;}
 if(get(record+8,8)==get(volume+0x810,8))return 2;
 S(0xa73cf88,volume,node,scratch,0,0,0,0,3);
 u64 filesize=get(scratch,8);
 S(0xa7ac278,node,0,0,0,0,0,0,1);
 S(0x802e8ac,node+0xa0,0,0,0,0,0,0,1);
 (void)initial_flags;
 /* Actual APFS a744bcc..be0 ABI, including its flags and filesize. */
 u64 err=S(0x818ddc8,vp,upl,get(record+0x18,4),get(record+0x20,8),
             get(record+0x28,4),filesize,get(record+0x30,4),7);
 (void)err;return 2; /* tail intentionally outside this prefix oracle */
}
