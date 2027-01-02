/* Readable target early-kdebug producer, with strict runtime/counter inputs. */
#include <stdint.h>
#include <string.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);
 int(*write)(void*,U,U,unsigned,U);int(*arch)(void*,U,unsigned,U*);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)

static int early_finish(Environment *e,const U args[5],U thread,U offset) {
 U cpu,again,counter,index;
 for(;;){
  if(!e->arch(e->ctx,K(841b9ac),UINT32_C(0xd53be0cc),&counter))return 0;
  LD(841b9b0,thread+0x1a0,8,cpu);
  LD(841b9b4,cpu+0x50,8,again);
  if(again==offset)break;
  offset=again;
 }
 LD(841b9c4,K(7a78db0),4,index);
 U row=K(ac10000)+index*64;
 ST(841b9cc,row,8,counter+offset); ST(841b9cc,row+8,8,args[1]);
 ST(841b9d0,row+0x10,8,args[2]); ST(841b9d0,row+0x18,8,args[3]);
 ST(841b9d4,row+0x20,8,args[4]); ST(841b9d4,row+0x28,8,0);
 ST(841b9dc,K(7a78db0),4,(uint32_t)(index+1));
 return 1;
}

int startup_early_trace(Environment *e,const U args[5]) {
 U done,index,thread,cpu,number,master,offset,enabled;
 LD(841b934,K(7a78dac),1,done);
 if(done==1){
  LD(841b944,K(aba4430),4,enabled);
  return (enabled&UINT32_C(0xfffffff7))?2:1; /* target tailcall remains explicit */
 }
 LD(841b958,K(7a78db0),4,index);
 ST(841b968,K(7a78db4),1,index>255);
 if(index>255)return 1;
 if(!e->arch(e->ctx,K(841b974),UINT32_C(0xd538d089),&thread))return 0;
 LD(841b978,thread+0x1a0,8,cpu);
 LD(841b97c,cpu,2,number);
 LD(841b984,K(7a78db8),4,master);
 if((uint32_t)(int32_t)(int16_t)number!=(uint32_t)master)return 1;
 U row=K(ac10000)+index*64;
 ST(841b99c,row+0x30,4,args[0]);
 LD(841b9a0,thread+0x1a0,8,cpu);
 LD(841b9a4,cpu+0x50,8,offset);
 return early_finish(e,args,thread,offset);
}

int startup_log_after_counter(Environment*e,const U args[5],U thread,U offset,
 uint32_t subsystem,U guard_expected){
 int status=early_finish(e,args,thread,offset);if(status!=1)return status;
 ST(8053484,K(abc8120),4,subsystem);
 U guard;LD(8053494,K(ab4d000),8,guard);
 if(guard!=guard_expected)return 2; /* real stack-canary failure edge */
 return 1;
}

void startup_name_words(const char*name,U words[4]){
 unsigned char text[32]={0};
 for(unsigned i=0;i<31 && name[i];++i)text[i]=(unsigned char)name[i];
 memcpy(words,text,32);
}
