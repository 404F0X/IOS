/* Independent queue-constructor and existing-region high-end allocation model. */
#include <stdint.h>
#include <string.h>
void queue_initial_states(uint8_t states[8]) {memset(states,255,8);}
void queue_global_object(uint64_t first,uint64_t old_header,uint64_t request,
                         uint64_t result[4]) {
 uint64_t needed=(request+15)&~UINT64_C(7);
 if(needed<32)needed=32;
 uint64_t remaining=(old_header&~UINT64_C(3))-needed;
 result[0]=first+remaining+8;
 result[1]=remaining|1;
 result[2]=needed|2;
 result[3]=needed;
}
