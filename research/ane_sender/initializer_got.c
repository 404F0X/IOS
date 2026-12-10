#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Independent readable format8 / arm_init / initializer-prefix semantics.
 * No entropy, guard default, PAuth result or IOKit object is manufactured. */
int initializer_got_rebase(uint64_t raw,uint64_t cache_base,uint64_t *result) {
    if ((raw>>63) || ((raw>>30)&3)) return 0;
    *result=cache_base+(raw&UINT64_C(0x3fffffff));
    return 1;
}
uint64_t initializer_guard_publication(uint64_t early_random_result) {
    return early_random_result&UINT64_C(0xffffffffffff00ff);
}
struct initializer_prefix {
    uint64_t driver_e0a8,driver_34d4,driver_13c,format,root_slot;
    uint64_t output,capacity,guard_stack;
};
void initializer_before_format(uint64_t driver,uint64_t sp,uint64_t root_slot,
                               struct initializer_prefix *out) {
    *out=(struct initializer_prefix){driver+0xe0a8,driver+0x34d4,driver+0x13c,
        UINT64_C(0xfffffe0007322354),root_slot,sp+0x10,0x20,sp+0x38};
}
/* The real formatter first emits literal bytes, then reads its mutable
 * decimal-format policy global before consuming %d. Stop at that dependency. */
size_t initializer_literal_prefix(char *out,size_t capacity,const char *format) {
    size_t n=0;
    while (format[n] && format[n]!='%' && n<capacity) { out[n]=format[n];n++; }
    return n;
}
