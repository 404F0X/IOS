/* Actual dispatcher record -> phase writer -> startup log strict prefix. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int permanent_dispatch_phase(Environment*e,U record,U upto){
 U subsystem,guard,logged;
 LD(8730ccc,record,4,subsystem);if(subsystem>upto)return -2;
 ST(8730cdc,K(7a92e04),4,(uint32_t)(subsystem-1));
 LD(8730ce0,record,4,subsystem);
 LD(8053428,K(ab4d000),8,guard);
 LD(8053434,K(abc8120),4,logged);
 return -3;
}
