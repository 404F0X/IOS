#include <stdint.h>
#include <string.h>
uint8_t cold_class_after_guard(uint8_t value) {return value&1?value:1;}
void class_pool_initial_slots(uint8_t slots[0xe00]) {memset(slots,0,0xe00);}
uint32_t first_vm_critical_word(uint32_t prior_daif) {return (prior_daif&0x80?0:1)+1;}
uint64_t mutex_result_from_empty_resource_queue(uint32_t reader,uint32_t writer) {
 return reader==writer?UINT64_MAX:0;
}
