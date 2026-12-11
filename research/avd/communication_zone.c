/* Reuse only the independent source algorithms, never a previous result. */
#include "../ane_sender/typed_cold.c"
void zone_normal_prefix(unsigned char thread[0x578],unsigned char lock[8],
                        uint64_t thread_address,int acquire_cold_lock){
    uint32_t preemption;memcpy(&preemption,thread+0x1a8,4);
    ++preemption;memcpy(thread+0x1a8,&preemption,4);
    if(acquire_cold_lock)memcpy(lock,&thread_address,8);
}
