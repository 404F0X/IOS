/* Independent target semantics. Calls consume the same caller-owned state;
 * panic memory, typed allocations and synchronization never default to success. */
#include <stdint.h>
typedef uint64_t U;
typedef struct {void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);
 int(*auth)(void*,U,unsigned,U,U,U*);int(*call)(void*,U,U,unsigned,const U*,U*);} Environment;
typedef struct {U x0,stop_pc;} Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define RD(pc,a,n,v) do{r->stop_pc=K(pc);if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define CALL(pc,t,n,...) do{U av[8]={__VA_ARGS__};r->stop_pc=K(pc);if(!e->call(e->ctx,K(pc),(t),(n),av,&v))return 0;}while(0)
static U blend(U a,unsigned d){return(a&UINT64_C(0xffffffffffff))|((U)d<<48);}
static int auth(Environment*e,Result*r,U pc,unsigned key,U raw,U modifier,U*out){
 r->stop_pc=pc;return e->auth(e->ctx,pc,key,raw,modifier,out);
}
int sep_failure(Environment*e,U entry,U object,U arg1,U arg2,Result*r){
 U v=0,pointer,table,slot,target,index,mode,backing;
 r->x0=object;r->stop_pc=entry;
 if(entry==K(951ae44)){
  RD(951ae5c,object+0xf8,8,pointer);
  if(!pointer){r->x0=0;return 1;}
  CALL(951ae64,K(9523ac4),1,pointer);
  if((uint32_t)v){CALL(951ae80,K(9536014),2,object+0xf8,object);return -2;}
  r->x0=v;return 1;
 }
 if(entry==K(9523ac4)){
  RD(9523ad8,object+0x10,8,pointer);RD(9523adc,object+0x1c,4,index);
  CALL(9523ae4,K(9522fbc),3,pointer,index,1);
  RD(9523ae8,object+0x20,8,pointer);RD(9523aec,pointer,1,v);
  r->x0=v>31;return 1;
 }
 if(entry==K(a1449d0)){
  RD(a1449d4,object+0x10,8,v);r->x0=v;return 1;
 }
 if(entry==K(8651914)){
  RD(8651918,object+0x20,4,v);
  if((v&0xf0)==0x20){RD(8651928,object+0xb8,8,v);}
  else{RD(8651930,object+0x60,8,pointer);RD(8651934,pointer,8,v);}
  r->x0=v;return 1;
 }
 if(entry==K(9522fbc)){
  index=(uint32_t)arg1;mode=arg2;
  RD(9522fe0,K(7cf7018),8,table);slot=table+0x88;RD(9522fe4,slot,8,target);
  if(!auth(e,r,K(9522ff0),1,target,blend(slot,0x13d7),&target))return 0;
  CALL(9522ff0,target,1,object);backing=v;
  RD(9522ff4,backing,8,table);
  if(!auth(e,r,K(9523000),0,table,blend(backing,0xcda1),&table))return 0;
  slot=table+0x148;RD(952300c,slot,8,target);
  if(!auth(e,r,K(952301c),1,target,blend(slot,0xf4f4),&target))return 0;
  CALL(952301c,target,1,backing);
  if((int32_t)index<0){r->x0=v;return 1;}
  RD(9523024,object+0x30,4,pointer);
  if((int32_t)(uint32_t)pointer<=(int32_t)index){r->x0=v;return 1;}
  RD(9523030,object+0x38,8,pointer);pointer+=v+index*16;
  RD(952303c,pointer+8,8,arg1);RD(9523040,pointer+4,4,arg2);
  RD(9523044,object,8,table);
  if(!auth(e,r,K(9523050),0,table,blend(object,0xcda1),&table))return 0;
  /* XPACD/canonicality check follows successful authentication in this explicit
   * canonical48 software profile, just as in the native architecture adapter. */
  if(mode&1){slot=table+0x90;RD(9523070,slot,8,target);
   if(!auth(e,r,K(952309c),1,target,blend(slot,0x1e4f),&target))return 0;
   CALL(952309c,target,3,object,arg1,arg2);
  }else{slot=table+0x88;RD(95230b0,slot,8,target);
   if(!auth(e,r,K(95230dc),1,target,blend(slot,0x703a),&target))return 0;
   CALL(95230dc,target,3,object,arg1,arg2);
  }
  r->x0=v;return 1;
 }
 if(entry==K(9523938)){
  CALL(952395c,K(8581240),2,K(7d013d8),0x28);
  /* Allocation has not returned in the retained native context. */
  return -2;
 }
 return -3;
}
