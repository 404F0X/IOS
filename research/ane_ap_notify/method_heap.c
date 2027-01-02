/* Independent region and high-end allocation model; no target instruction lift. */
#include <stdint.h>
#include <stddef.h>
typedef uint64_t U;

U method_heap_first(U region) { return ((region+15)&~(U)7)-8; }
U method_heap_end(U region,U size) { return ((region+size-24)&~(U)7)-8; }
U method_heap_needed(U request) {
    U size=(request+15)&~(U)7;
    return size<32?32:size;
}
U method_heap_pop(U first,U *remaining,U request,U *header) {
    U need=method_heap_needed(request);
    if(need>*remaining) return 0;
    *remaining-=need;
    *header=need|2;
    return first+*remaining+8;
}
