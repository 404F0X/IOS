/* Public create_zone_for_size: the name allocation precedes any zone creation.
 * No success result or zone/statistics pointer is fabricated. */
#include <stdint.h>
typedef uint64_t U;
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);
 int(*arch)(void*,U,uint32_t,U*);}Environment;
typedef struct{U size,zone,name_bytes,alignment;}Result;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
int sep_zones(Environment*e,unsigned mode,U index,U size,Result*r){
 U thread;
 if(mode==0){
  if(!e->read(e->ctx,K(872e148),K(7014838)+2*index,2,&r->size))return 0;
  return 1;
 }
 if(mode!=1)return -3;
 r->size=size;r->zone=K(ab61000);r->name_bytes=32;r->alignment=0;
 /* The original allocator's first architectural dependency is the current
  * thread, before the preemption count or permanent zone ticket is read. */
 if(!e->arch(e->ctx,K(8085170),UINT32_C(0xd538d099),&thread))return 0;
 (void)thread;return -2;
}
