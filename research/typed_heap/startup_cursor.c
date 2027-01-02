/* Independent source comparator + complete record-set checks. */
#include <stdint.h>
#include <stdlib.h>
typedef uint64_t U;
struct startup_entry{uint32_t subsystem,rank;U func,arg;};
static int startup_entry_cmp(const void*e1,const void*e2){
 const struct startup_entry*a=e1,*b=e2;
 if(a->subsystem==b->subsystem){
  if(a->rank==b->rank)return 0;
  return a->rank>b->rank?1:-1;
 }
 return a->subsystem>b->subsystem?1:-1;
}
void startup_reference_sort(struct startup_entry*entries,U n){
 qsort(entries,(size_t)n,sizeof(*entries),startup_entry_cmp);
}
typedef struct{void*ctx;int(*read)(void*,U,U,unsigned,U*);int(*write)(void*,U,U,unsigned,U);} Environment;
#define K(x) (UINT64_C(0xfffffe0000000000)+UINT64_C(0x##x))
#define LD(pc,a,n,v) do{if(!e->read(e->ctx,K(pc),(a),(n),&(v)))return 0;}while(0)
#define ST(pc,a,n,v) do{if(!e->write(e->ctx,K(pc),(a),(n),(v)))return 0;}while(0)
int startup_dispatch_first_log(Environment*e,U upto){
 U cursor,subsystem,guard,logged,name;
 LD(8730cb4,K(ac15b18),8,cursor);
 if(cursor>=K(ac7f728))return -2;
 LD(8730ccc,cursor,4,subsystem);if(subsystem>upto)return -2;
 ST(8730cdc,K(7a92e04),4,(uint32_t)(subsystem-1));
 LD(8730ce0,cursor,4,subsystem);LD(8053428,K(ab4d000),8,guard);
 LD(8053434,K(abc8120),4,logged);if(subsystem<=logged||subsystem>16)return -2;
 LD(8053454,K(79d2f98)+8*subsystem,8,name);return -3;
}
