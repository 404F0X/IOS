/* Readable finite empty-command-line continuation of actual startup calls. */
#include <stdint.h>
typedef uint64_t U;
typedef struct { void *ctx; int (*read)(void *,U,U,unsigned,U *);
 int (*write)(void *,U,U,unsigned,U); } Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do { if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0; } while(0)
#define ST(pc,a,n,v) do { if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0; } while(0)
static int empty_tunable(Environment *e,U spec) {
 U str,name,var,width,boot,first;
 LD(8730eac,spec+21,1,str);
 LD(8730eb0,spec,8,name); LD(8730eb0,spec+8,8,var);
 LD(8730eb4,spec+16,4,width); LD(8730ebc,K(7ad5568),8,boot);
 LD(87013a4,boot+0x6c,1,first);
 (void)name;(void)var;(void)str;
 if(width==UINT32_MAX || first)return -2;
 return 1;
}
int startup_first_callback(Environment *e,U record) {
 U function,spec;
 LD(8730ce8,record+8,8,function); LD(8730ce8,record+16,8,spec);
 if((function&UINT64_C(0xffffffffffff))!=UINT64_C(0xfe0008730e98))return -2;
 int result=empty_tunable(e,spec); if(result!=1)return result;
 ST(8730cf8,K(ac15b18),8,record+24); return 1;
}
int startup_following_callbacks(Environment *e,U record,U upto) {
 for(;;) {
  U subsystem,logged,guard,endguard,function,spec;
  if(record>=K(ac7f728))return -2;
  LD(8730ccc,record,4,subsystem);if(subsystem>upto)return -2;
  ST(8730cdc,K(7a92e04),4,(uint32_t)(subsystem-1));
  LD(8730ce0,record,4,subsystem);
  LD(8053428,K(ab4d000),8,guard); LD(8053434,K(abc8120),4,logged);
  if(logged<subsystem)return -2;
  LD(8053494,K(ab4d000),8,endguard);if(guard!=endguard)return -2;
  LD(8730ce8,record+8,8,function);LD(8730ce8,record+16,8,spec);
  function=(function&UINT64_C(0xffffffffffff))|UINT64_C(0xffff000000000000);
  if(function==K(8730e98)) {
   int result=empty_tunable(e,spec);if(result!=1)return result;
   record+=24;ST(8730cf8,K(ac15b18),8,record);
  } else if(function==K(8730d20)) {
   U base,dtguard,initialized;
   LD(8730d3c,spec,8,base);
   LD(8700a7c,K(ab4d000),8,dtguard);
   LD(8700a94,K(7ad53f0),4,initialized);
   (void)base;(void)dtguard;(void)initialized;
   return -2; /* Later DT traversal requires its real initialization. */
  } else return -2;
 }
}
