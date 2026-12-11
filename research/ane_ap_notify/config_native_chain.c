/* Only new allocation/critical-section inputs; no target instruction lift. */
#include "method_heap.c"
#include "runtime_singleton.c"
U config_native_page(uint32_t shift) { return (U)1<<shift; }
U config_native_page_mask(uint32_t shift) { return ((U)1<<shift)-1; }
U config_native_query_page(U site,uint32_t shift) { return site>>shift; }
U config_native_query_va(U site,uint32_t shift) { return (site>>shift)<<shift; }
