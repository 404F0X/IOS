/* Readable vm_swap_put, XNU10063.141.1 algorithm with target142.1 fields.
 * This is a comparison implementation, not a guest service or success shim.
 * Locks, clocks and callees are explicit services. Nonzero service status
 * propagates a stop before interpreting that service's return value.
 * The executable guest implementation is the complete original-word map.
 */
#include <stdint.h>
#include <stddef.h>
typedef int (*read_fn)(uint64_t,void *,unsigned);
typedef int (*write_fn)(uint64_t,const void *,unsigned);
enum swap_service { S_LOCK, S_UNLOCK, S_CLOCK_SECONDS, S_WAKE, S_WAIT,
                    S_BLOCK, S_GETREF, S_IO, S_FINISH };
typedef int (*service_fn)(unsigned,const uint64_t *,uint64_t *);
#define K UINT64_C(0xfffffe0000000000)
#define GET(v,a,n) do { (v)=0;if(!rd((a),&(v),(n)))return -1; } while(0)
#define SET(a,v,n) do { uint64_t q=(v);if(!wr((a),&q,(n)))return -1; } while(0)
#define CALL(id) do { int s=service((id),args,&ret);if(s)return s; } while(0)

int vm_swap_put_readable(read_fn rd,write_fn wr,service_fn service,
 uint64_t addr,uint64_t f_offset,uint32_t size,uint64_t c_seg,uint64_t soc,
 uint64_t *result) {
 uint64_t swf,segidx=0,file_offset=0,index=0,bitmap=0,csegs=0,vp;
 uint64_t flags,nsegs,used,hint,byte,chunk,count,max,stop,sec;
 uint64_t files,configured,allocated,hiwater,lastfail,creating,flushing;
 uint64_t args[8]={0},ret=0;
 int retried=0,waiting=0,should_create,drop_iocount=0;
 if(!addr||!f_offset){*result=5;return 0;}
 GET(stop,K+0xaba0da8,4);
 if(stop){*result=5;return 0;}
retry:
 args[0]=K+0xab9a2c8;CALL(S_LOCK);
 GET(swf,K+0xab5b300,8);
 while(swf!=K+0xab5b300) {
  GET(flags,swf+0x40,1);GET(nsegs,swf+0x34,4);
  GET(used,swf+0x38,4);GET(hint,swf+0x44,4);
  if((flags&1)&&used<nsegs&&hint<nsegs) {
   GET(bitmap,swf+0x28,8);
   for(segidx=hint;segidx<nsegs;segidx++) {
    GET(byte,bitmap+(segidx>>3),1);
    if(byte&(1u<<(segidx&7)))continue;
    SET(bitmap+(segidx>>3),byte|(1u<<(segidx&7)),1);
    GET(chunk,K+0xab5b318,8);file_offset=segidx*chunk;
    SET(swf+0x38,(uint32_t)(used+1),4);
    GET(count,swf+0x48,4);SET(swf+0x48,(uint32_t)(count+1),4);
    GET(csegs,swf+0x50,8);SET(csegs+segidx*8,c_seg,8);
    GET(index,swf+0x3c,4);
    GET(count,K+0xab5b2cc,4);count=(uint32_t)(count+1);
    SET(K+0xab5b2cc,count,4);GET(max,K+0xab5b2d0,4);
    if(count>max)SET(K+0xab5b2d0,count,4);
    goto allocated_slot;
   }
  }
  GET(swf,swf,8);
 }
 /* No slot: the target wakes/waits under the lock, unlocks, then blocks.
  * A hibernation flush may retry exactly once after that block.
  */
 CALL(S_CLOCK_SECONDS);sec=ret;
 GET(files,K+0xab5b294,4);GET(configured,K+0xab5b290,4);
 GET(allocated,K+0xab5b2c4,4);GET(count,K+0xab5b2cc,4);
 GET(hiwater,K+0xab5b320,4);GET(lastfail,K+0xab5b2d8,8);
 should_create=(int32_t)files<(int32_t)configured &&
  (uint32_t)(allocated-count)<hiwater && sec-lastfail>=16;
 if(should_create) {
  GET(creating,K+0xab9a2d8,4);
  if(!creating){args[0]=K+0xab5b270;args[1]=args[2]=0;CALL(S_WAKE);}
  waiting=1;args[0]=K+0xab5b294;args[1]=1;args[2]=1000;
  args[3]=1000000;CALL(S_WAIT);
 } else {
  GET(flushing,K+0xab5b3c8,4);
  if(flushing)SET(K+0xab5b3cc,1,4);
 }
 args[0]=K+0xab9a2c8;CALL(S_UNLOCK);
 if(waiting) {
  args[0]=args[1]=args[2]=0;CALL(S_BLOCK);
  GET(flushing,K+0xab5b3c8,4);
  if(!retried&&flushing==1){retried=1;goto retry;}
 }
 GET(count,K+0xab5b288,8);SET(K+0xab5b288,count+1,8);
 *result=5;return 0;

allocated_slot:
 CALL(S_CLOCK_SECONDS);sec=ret;
 GET(files,K+0xab5b294,4);GET(configured,K+0xab5b290,4);
 /* Keep the target's short circuit: no elapsed-time read is necessary when
  * spare capacity already exceeds high water (the exercised branch).
  */
 if((int32_t)files<(int32_t)configured) {
  GET(allocated,K+0xab5b2c4,4);GET(hiwater,K+0xab5b320,4);
  if((uint32_t)(allocated-count)<hiwater) {
   GET(lastfail,K+0xab5b2d8,8);GET(creating,K+0xab9a2d8,4);
   if(sec-lastfail>=16&&!creating) {
    args[0]=K+0xab5b270;args[1]=args[2]=0;CALL(S_WAKE);
   }
  }
 }
 args[0]=K+0xab9a2c8;CALL(S_UNLOCK);
 SET(f_offset,file_offset|(index<<33),8);
 if(soc) {
  SET(soc+8,0,4);SET(soc+0xc,size,4);
  SET(soc+0x10,c_seg,8);SET(soc+0x18,swf,8);SET(soc+4,0,4);
 }
 GET(vp,swf+0x18,8);args[0]=vp;CALL(S_GETREF);
 if(ret)goto finish;
 args[0]=vp;args[1]=file_offset;args[2]=addr;
 args[3]=size>>14;args[4]=0;args[5]=soc?soc+0x28:0;
 CALL(S_IO);drop_iocount=1;
 if(!ret&&soc){*result=0;return 0;}
finish:
 args[0]=swf;args[1]=f_offset;args[2]=ret;args[3]=drop_iocount;
 CALL(S_FINISH);*result=ret;return 0;
}
