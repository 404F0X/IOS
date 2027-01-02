#include <stddef.h>
#include <stdio.h>

/* XNU10063.141.1 osfmk/kern/printf.c:232 declares the same FALSE static
 * initializer. C zero initialization is supplied by the loader, not a boot
 * argument or a successful callback. */
static int reference_doprnt_truncates;
int initializer_format_static_policy(void) { return reference_doprnt_truncates; }
int initializer_format_reference(char *buffer,size_t capacity,int index) {
    return snprintf(buffer,capacity,"/arm-io/ane%d",index);
}
