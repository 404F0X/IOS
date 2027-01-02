/* Readable persistent-state projection, not an instruction/locking emulator.
 * Public XNU10063.141.1 vm_compressor_backing_store.{c,h},
 * vm_compressor_backing_file.c; offsets/authentication confirmed in142.1.
 * The signed function argument must be produced by the real PACIA instruction.
 */
#include <stdint.h>
#include <string.h>
static void put(void *p, unsigned off, const void *v, unsigned n) {
 memcpy((unsigned char *)p+off,v,n);
}
void swapout_context_fields(void *soc, uint64_t soc_va, uint64_t signed_iodone) {
 uint32_t error=0;
 put(soc,0x28,&soc_va,8); put(soc,0x30,&signed_iodone,8);
 put(soc,0x38,&error,4);
}
void swapfile_publish_iodone(void *upl, uint64_t context) {
 put(upl,0x50,&context,8);
}
void swapout_completion_fields(void *soc, uint32_t error, uint32_t *done_count) {
 uint32_t done=1;
 put(soc,4,&done,4); put(soc,8,&error,4); ++*done_count;
}
/* Serial persistent projection of the exercised spin/no-waiter path.
 * Complex interlock/wakeup/AST behavior remains in the actual target map.
 */
int spin_unlock_fields(uint32_t owner, uint32_t *state, uint32_t *preemption) {
 if(owner!=(*state&0x0fffffff) || !(*state&0x20000000) ||
    (*state&0x40000000) || *preemption<=1) return 1;
 *state=0; --*preemption; return 0;
}
/* A valid, unlocked, no-turnstile mutex in a permanent lock group. */
void upl_destroy_lock_fields(void *upl, uint32_t *group_mutex_count) {
 uint32_t type_none=0;
 uint64_t destroyed_group_and_state=UINT64_C(0xf0fe200700000000);
 put(upl,0,&type_none,4);
 put(upl,4,&destroyed_group_and_state,8);
 --*group_mutex_count;
}

/* Supported small-zone/per-CPU magazine projection. It is an independent
 * comparison oracle, never the guest allocator service. Unhandled states
 * return nonzero before projection writes; these are not kernel error codes.
 * Heap/view selection is normalized to the actual expected heap and stats.
 */
typedef int (*zone_read_fn)(uint64_t,void *,unsigned);
typedef int (*zone_write_fn)(uint64_t,const void *,unsigned);
#define KB UINT64_C(0xfffffe0000000000)
static int zget(zone_read_fn rd,uint64_t a,unsigned n,uint64_t *v) {
 *v=0;return rd(a,v,n);
}
#define ZREAD(v,a,n) do { if(!zget(rd,a,n,&v))return 1; } while(0)
#define ZWRITE(a,v,n) do { uint64_t zvalue=(v);if(!wr(a,&zvalue,n))return 1; } while(0)
int small_zone_free_projection(zone_read_fn rd,zone_write_fn wr,uint64_t address,
 uint64_t requested,uint64_t stats,uint64_t thread,uint32_t expected_heap) {
 uint64_t table,low,high,metadata,security,size,reciprocal,offset,cache,cpu,depth;
 uint64_t cpu_index,count,capacity,slots,freed;
 if(!address)return 0;
 if(requested>0x8000)return 2;
 ZREAD(table,KB+0x79d3b18,8);
 ZREAD(low,KB+0x79d3ab0,8);ZREAD(high,KB+0x79d3ab8,8);
 if(address<low||address>=high)return 2;
 ZREAD(metadata,table+((address>>14)&0xffffffff)*16,2);
 if((metadata&0xf000)==0xe000)return 2;
 uint64_t index=metadata&0x3ff,zone=KB+0xab60f40+index*0xc0;
 ZREAD(security,KB+0x79d69a8+index*4,4);
 if(((security>>8)&3)!=expected_heap)return 3;
 ZREAD(size,zone+0x34,2);ZREAD(offset,zone+0x36,2);
 ZREAD(reciprocal,zone+0x30,4);
 if(!size||requested>size||
    (uint32_t)(reciprocal*((address&0x3fff)-offset))>=reciprocal)return 2;
 ZREAD(cpu,thread+0x1a0,8);ZREAD(cpu_index,cpu,2);
 uint64_t delta=(uint64_t)(uint32_t)(int16_t)cpu_index<<14;
 ZREAD(depth,thread+0x1a8,4);
 if(!depth||depth==0xffffffff)return 2;
 ZREAD(cache,zone+0x40,8);if(!cache)return 2;cache+=delta;
 ZREAD(count,cache+6,2);ZREAD(capacity,KB+0x79d67b8,2);
 if(count>=capacity)return 4;
 ZREAD(slots,cache+0x10,8);ZREAD(freed,stats+delta+8,8);
 unsigned char zero[64]={0};
 for(uint64_t k=0;k<size;k+=64) {
  unsigned n=size-k<64?(unsigned)(size-k):64;
  if(!wr(address+k,zero,n))return 1;
 }
 ZWRITE(thread+0x1a8,depth+1,4);
 ZWRITE(stats+delta+8,freed+size,8);
 ZWRITE(cache+6,count+1,2);ZWRITE(slots+8*count,address,8);
 ZWRITE(thread+0x1a8,depth,4);
 return 0;
}
