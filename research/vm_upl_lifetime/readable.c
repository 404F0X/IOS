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
