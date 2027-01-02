/* Readable public-source prefix and first name request, without zone results. */
#include <stdint.h>
#include <stdio.h>
typedef uint64_t U;
typedef struct {void *ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int data_heap_guard_prefix(Environment *e){
 U pair,heap,guard;uint32_t size=32,step=16;
 ST(872d79c,K(ac14b20),8,32768);
 LD(872d7a4,K(700d9f8),8,pair);ST(872d7b0,K(ac14ab8),8,pair);
 for(unsigned i=0;i<10;i++){
  pair=(U)(size+step)|((U)(size+2*step)<<32);
  ST(872d7cc,K(ac14ac0)+8*i,8,pair);size+=2*step;step*=2;
 }
 LD(872d7e4,K(7ad5e70),1,heap);if(heap!=2)return -2;
 LD(872f744,K(ab4d000),8,guard);return 1;
}
unsigned data_heap_first_request(uint32_t sizes[22],char name[32],U request[3]){
 uint32_t size=32,step=16;sizes[0]=16;sizes[1]=32;
 for(unsigned i=0;i<10;i++){
  sizes[2+2*i]=size+step;sizes[3+2*i]=size+2*step;
  size+=2*step;step*=2;
 }
 unsigned n=(unsigned)snprintf(name,32,"%s.%u","kalloc",sizes[0]);
 request[0]=K(ab61000);request[1]=n+1;request[2]=0;return n;
}
