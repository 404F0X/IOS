/* Reuse the independent allocator model, with only new receiver input. */
#include "method_heap.c"
#include "resource_pool_client.c"
uint32_t factory_receiver_count(uint32_t reserved) { return 200-reserved; }
