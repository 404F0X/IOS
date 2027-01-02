/* Readable semantics of driver initializer 8eb1308's mode publication.
 * 8eb1348/134c produce driver+e0a8, 8eb13ec produces W20=1,
 * and 8eb1880 stores the little-endian halfword at that base+40.
 * Caller supplies allocated driver storage of at least 0xe0ea bytes.
 * This is the initializer field block, not the full driver lifecycle. */
#include <stdint.h>
void ane_driver_initialize_mode(uint8_t *driver) {
    driver[0xe0e8]=1;
    driver[0xe0e9]=0;
}
