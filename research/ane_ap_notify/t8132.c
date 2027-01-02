/* IPC_initEndPoint's actual C0/type100 selection, after configuration writes.
 * The receiver/endpoint/stride are an explicit component-entry ABI. This
 * computes an address; it performs no device access or endpoint activation.
 */
#include <stdint.h>
typedef int (*notify_read)(void *,uint64_t,uint64_t,unsigned,uint64_t *);
typedef int (*notify_write)(void *,uint64_t,uint64_t,unsigned,uint64_t);
struct notify_bus { void *ctx; notify_read read; notify_write write; };
int notify_t8132(struct notify_bus *bus,uint64_t receiver,uint64_t endpoint,
                uint64_t stride,uint64_t type_offset) {
    const uint64_t base=UINT64_C(0xfffffe0000000000);
    uint64_t driver,variant,type;
    if (!bus->read(bus->ctx,base+0x8f05a40,receiver+0x220,8,&driver) ||
        !bus->read(bus->ctx,base+0x8f05a48,driver+type_offset,4,&variant)) return -1;
    if (variant!=0xc0) return 0;
    if (!bus->read(bus->ctx,base+0x8f05b24,driver+0x15c,4,&type)) return -1;
    if (type!=0x100) return 0;
    return bus->write(bus->ctx,base+0x8f05b80,
        receiver+endpoint*stride+0x1b8,8,UINT64_C(0x501660000)) ? 1 : -1;
}
