#include <stddef.h>
#include <string.h>

/* Public IODeviceTreeAlloc requests makePlane(kIODeviceTreePlane).
 * This reference supplies only the name/length semantics; no object, vtable,
 * symbol-pool result, thread context or plane publication is returned. */
size_t initializer_registry_name(char *out,size_t capacity) {
    static const char name[]="IODeviceTree";
    size_t length=strlen(name);
    if (capacity) {
        size_t n=length<capacity-1?length:capacity-1;
        memcpy(out,name,n);out[n]=0;
    }
    return length;
}
