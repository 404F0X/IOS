/* Target libsptm_init87268b0 and sptm_check_inflight8726ff8.
 * The public XNU10063.141.1 arm_init_sptm.c:643 calls this helper using
 * &const_sptm_args.libsptm_state; target arm_init binds that member at+d0.
 * Field names below describe accesses, not an unavailable private header. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
int shared_metadata_init(API*api,U args,U *status){
 if(!args){*status=2;return 0;}
 /* The original LDP reads both values before publishing either one. */
 for(unsigned i=0;i<5;i++){
  U first,second;R(args+8+i*16,8,first);R(args+16+i*16,8,second);
  W(B+0x7ad6470+i*16,8,first);W(B+0x7ad6478+i*16,8,second);
 }
 U count,first,second,version;
 R(args+0x58,4,count);W(B+0x7ad64c0,4,count);
 R(args+0x60,8,first);R(args+0x68,8,second);
 W(B+0x7ad64c8,8,first);W(B+0x7ad64d0,8,second);
 R(args+0x70,4,count);W(B+0x7ad64d8,4,count);
 R(args,4,version);
 if(version>=3){
  R(args+0x78,8,first);R(args+0x80,8,second);
  W(B+0x7ad64e0,8,first);W(B+0x7ad64e8,8,second);
  R(args+0x88,4,count);W(B+0x7ad64f0,4,count);
 }
 *status=0;W(B+0x7ad6468,1,1);return 0;
}
int shared_metadata_check_inflight(API*api,U physical,U output,U *status){
 U ready,begin,end,table,count,record=0,value;
 R(B+0x7ad6468,1,ready);if(!ready){*status=1;return 0;}
 if(!output){*status=2;return 0;}
 R(B+0x7ad6480,8,begin);R(B+0x7ad6488,8,end);
 if(physical>=begin&&physical<end){
  R(B+0x7ad64a8,8,table);record=table+((physical-begin)>>14)*16;
 }else{
  R(B+0x7ad64c0,4,count);
  if(!count){*status=4;return 0;}
  R(B+0x7ad64c8,8,table);
  uint32_t low=0,high=(uint32_t)count-1,index=high>>1,ppn=(uint32_t)(physical>>14);
  for(;;){
   U first,pages;R(table+(U)index*16+8,4,first);R(table+(U)index*16+12,2,pages);
   uint32_t limit=(uint32_t)(first+pages);
   if(first<=ppn&&ppn<limit){record=table+(U)index*16;break;}
   if(low==high){*status=4;return 0;}
   if(limit>ppn)high=index;else low=index+1;
   index=(uint32_t)(low+high)>>1;
  }
 }
 if(!record){*status=4;return 0;}
 R(record,2,value);*status=0;W(output,1,value!=0);return 0;
}
