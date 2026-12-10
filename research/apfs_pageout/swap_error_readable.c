/* Public XNU10063.141.1 vm_swap_put_finish/vm_swap_free algorithms, with
 * target field offsets. Real vnode_put and wakeup execute on another Bus. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {int(*read)(U,unsigned,U*);int(*write)(U,unsigned,U);int(*call)(U,U*,unsigned,U*);} API;
#define B UINT64_C(0xfffffe0000000000)
#define R(p,n,v) do{if(api->read((p),(n),&(v)))return 1;}while(0)
#define W(p,n,v) do{if(api->write((p),(n),(v)))return 1;}while(0)
int archived_call_identity(uint32_t instruction,U pc,U entry,U*out){
 if((instruction>>26)!=0x25)return 2;
 int64_t displacement=(int64_t)(int32_t)(instruction<<6)>>4;
 if(pc+(U)displacement!=entry)return 2;*out=pc+4;return 0;
}
static int lock(API*api,U thread){
 U owner,current;R(B+0xab9a2d0,8,current);if(current)return 2;
 R(thread+0x4a0,4,owner);W(B+0xab9a2d0,8,owner);return 0;
}
static int unlock(API*api,U thread){
 U owner,current;R(B+0xab9a2d0,8,current);R(thread+0x4a0,4,owner);
 if(owner!=current)return 2;W(B+0xab9a2d0,8,0);return 0;
}
static int wake(API*api,U event){
 U args[]={event,0,0},ignored;return api->call(B+0x8047c54,args,3,&ignored);
}
int swap_error_finish(API*api,U swf,U offset_cell,U error,U drop_iocount,U thread,U*out){
 U vnode,ignored,count,flags,handle,trim,p,queue=B+0xab5b300,index;
 if(drop_iocount){R(swf+0x18,8,vnode);U args[]={vnode};
  if(api->call(B+0x81a1b24,args,1,&ignored))return 1;}
 int rc=lock(api,thread);if(rc)return rc;
 R(swf+0x48,4,count);count=(uint32_t)(count-1);W(swf+0x48,4,count);
 R(swf+0x40,4,flags);
 if((flags&4)&&!count){W(swf+0x40,4,flags&~4U);if(wake(api,swf+0x40))return 1;}
 rc=unlock(api,thread);if(rc)return rc;
 if(!error){*out=0;return 0;}
 R(offset_cell,8,handle);R(B+0xab5b2d4,4,trim);if(trim)return 2;
 rc=lock(api,thread);if(rc)return rc;
 R(queue,8,p);
 while(p!=queue){R(p+0x3c,4,index);if(index==(handle>>33))break;R(p,8,p);}
 if(p==queue)return 2;R(p+0x40,4,flags);if(!(flags&3))return 2;
 U chunk,slot,bitmap,byte,bit,csegs,used,hint;
 R(B+0xab5b318,8,chunk);if(!chunk)return 2;
 slot=(handle&UINT64_C(0x1ffffffff))/chunk;bit=1U<<(slot&7);
 R(p+0x28,8,bitmap);R(bitmap+(slot>>3),1,byte);
 if(byte&bit){
  W(bitmap+(slot>>3),1,byte&~bit);R(p+0x50,8,csegs);W(csegs+slot*8,8,0);
  R(p+0x38,4,used);W(p+0x38,4,(uint32_t)(used-1));
  R(B+0xab5b2cc,4,used);W(B+0xab5b2cc,4,(uint32_t)(used-1));
  R(p+0x44,4,hint);if(hint>slot)W(p+0x44,4,slot);
 }
 U force,allocated,total_used,threshold,running;
 R(B+0xab5b2f8,4,force);
 if(force!=1){R(B+0xab5b2c4,4,allocated);R(B+0xab5b2cc,4,total_used);
  R(B+0xab5b328,8,threshold);force=threshold<=(uint32_t)(allocated-total_used);}
 if(force){R(B+0xab9a2dc,4,running);if(!running&&wake(api,B+0xab5b274))return 1;}
 R(B+0xab5b3d0,4,count);W(B+0xab5b3d0,4,(uint32_t)(count+1));
 rc=unlock(api,thread);if(rc)return rc;
 R(B+0xab5b278,8,count);W(B+0xab5b278,8,count+1);*out=5;return 0;
}
