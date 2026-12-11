/* Independent model for the newly exercised single-thread recursive mutex. */
#include <stdint.h>
int resource_pool_thread_acquire(uint64_t state[3],uint64_t thread)
{
    if((state[0]&~UINT64_C(3))==0) {state[0]=(state[0]&3)|thread;return 0;}
    if((state[0]&~UINT64_C(3))==thread) {state[2]++;return 0x20002;}
    return -1;
}
void resource_pool_thread_release(uint64_t state[3])
{
    if(state[2])state[2]--;else state[0]&=2;
}
